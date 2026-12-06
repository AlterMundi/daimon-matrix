# Receiver-compatible authority updates

A locally healthy sender does not establish a working cohort. SDK validators,
verified authority histories, application authority pins, visibility acceptance,
and receiving observers must agree before a rollout is complete.

## One authorized rollout

1. Resolve the affected bodies from the current signed inventory and the
   installed applications that trust the changing authority. Reconcile the
   maintenance target list against that set before using it. Include newly
   admitted bodies with an installed affected application and record any
   unavailable receiver explicitly.
2. Prepare the exact candidate SDK and public signed authority chain. Run the
   receiving validator against that chain before irreversible sender activation.
   Stage a content-addressed receiving code/SDK successor using the existing
   deployment adapter, retaining the original context and previous generations.
3. Keep new-epoch egress disabled or the selected Matrix sender quiesced through
   required receiver adoption and republication. An accepted authority commit is
   separate from enabling new-epoch egress: compatible candidate validation alone
   is not receiving readiness. Commit the exact signed authority only after the
   required preflight; once accepted, retain it and recover forward. Publish a
   credential-free update package for offline bodies, without Root custody,
   unlock files, provider logins or private routes. Ordinary code-only updates
   do not manufacture an authority transition or require unrelated interruption.
4. Under each receiver's existing runtime writer lock, use `adopt_peer_authority`
   (or `operator_messaging adopt-peer --peer-authority ... --peer-history ...`)
   for an already-known foreign being. The exact signed descendant must anchor
   the previously trusted control/history prefix. No new relationship ceremony
   is needed. It preserves local identity, custody, grants and routes, and retains
   the original remote ledger while advancing its verified copy.
5. Reload the receiver. Reissue a native visibility installation if it pins the
   changed runtime bundle. `republish --peer-being-ref ...` updates only selected
   trusted authority entries in each affected application and reissues its
   owner-local installation over the unchanged disclosure. Foreign acceptance
   bytes remain intact, require the same currently active body and credential,
   and verify in their exact historical epoch. Incarnation restart does not
   silently change the audience or replace the accepting key.
6. Verify each required receiver has selected the compatible validator, adopted
   the exact signed successor and loaded matching application/visibility state.
   After the last reload, compare that set of bodies with authenticated
   readback from the current processes. Each required receiver must report the
   expected authority and the active reader for the affected channel. A receiver
   missing from the operator targets or readback keeps the rollout open.
   Retain the adoption and authenticated observer/readiness receipts before
   enabling general new-epoch egress. Use only a scoped authorized probe for the
   receiving communication check, then retain actual intake/echo evidence before
   marking the cohort current. Neither publication, preflight nor authoring
   proves delivery. Explicit offline exclusions remain pending, never healthy.

For a Gateway worker with an owner-selected manifest pin, compare that pin to
the authenticated receiving manifest before enabling new turns. Once the body
and application have adopted the verified successor, advance the pin in the
selected worker profile while no turn is using that profile. Preserve its
incarnation, native session selection, provider account and tool grants. Verify
the installed worker through its ordinary pre-submission boundary with the
commit denied. This exercises the native tool catalog and identity checks
without submitting user content to a provider or replaying an earlier turn.

For a peer trusted only through an existing group, use the selected group's
verified authority history as the anchor. The owner-level `republish` operation
accepts the exact public successor and its history through `group_peer_successor`.
It verifies the existing application and the loaded group history before
publishing. The new group roster drops routes to bodies the successor retired.
It preserves membership, surviving routes, intake, client, stores and historical
files. The owning group selector must then retain the updated public history and
pin the newly published application before startup. Resume that selection
forward if an interruption leaves the application published first.

Sibling bodies added to a sender's signed manifest also advance its authority.
On 2026-12-01/02 receivers that had not adopted such an advance refused that
sender's messages with `intake_failure_unknown`. Every receiver adopts it:
`operator_messaging adopt-peer` plus `republish` for a direct peer, or cluster
`onboarding_peer` republish with `peer_history` for a group-only peer.
Afterwards re-select the reader gates: owner `runtime.reader-selection` revoke
then select, reusing the gate's `operation_id`. An unselected gate blocks sends
with `tribe_reader_unconfirmed`.

## Membership records (specs/tribe-membership.md)

On a rebuilt (v4) host a new member needs no receiver step: the admission
signed by Nicolás and CompAII (our tribe) or by Nicolás (other tribes) travels
in every host's `/dm-mailbox/v1/bindings` publication and each receiver adopts
it, then the member's authority anchored by its admission, then its address
binding, each with a receipt (`membership_adoption` in the membership store
and `authority_adoption` in the mailbox store). A removal signed by Nicolás alone travels the
same way. Retain those receipts as the adoption evidence for this runbook's
step 6; there is no group republication or reader-gate re-selection to do.
The rollout of the release that introduces these records follows the rest of
this runbook: receivers first, then senders (see the rollout plan in the
membership PR).

Steward credential records (`dm.tribe.steward-credential/v1`, specification
§3.2) are an authority change for every receiver: a record signed by an added
steward key verifies only on a host that adopted the addition. They travel
the same way and are adopted before admissions and removals. The verifier
ships with the membership v2 release, so hosts rebuilt from it accept them;
a host running older code refuses records signed by an added key and must be
updated first. Before the steward signs with an added key, preflight that
every required receiver's publication readback lists the
`credential:add:<kid>` record among its adopted records; until then keep
signing with the pinned key. A joint addition (new key plus CompAII) is
co-signed by CompAII's operator under its body key exactly like an admission.

## Restart and failure

Stages are prepared, accepted-awaiting-republication, and current. An interrupted
application/installation transition resumes through the same republication,
including an already selected application. Repeating a complete update adds no
application or remote-ledger generation. Persist the original request IDs and
never retransmit an uncertain message merely to obtain a green result.

After an accepted authority advance, recovery is forward only: preserve the
old files and proofs for investigation, but never restore obsolete active Root
heads or custody counters. Compatible previous software can be retained only
when it accepts the current signed state. Offline and failed adoption remain
explicit pending work; do not declare a whole cohort healthy from one body.

A receiving body of the *same* being uses its maintained local authority/custody
successor procedure, not foreign-peer adoption. Preserve its distinct body keys,
origin and native conversations. A body with no enrolled Matrix runtime requires
onboarding; this repair never invents membership or imports another body.

Historical onboarding preparations keep the exact capability map originally
issued. New methods do not retroactively add grants or invalidate that archive.
Preparation validation recognizes the complete map from Matrix
`9b2b8ec2c455d3bf316bc00dc9e1bac44e9d5094` by SHA256 of canonical JSON
`{role: sorted(methods)}`; its literal fixture is retained in
`tests/fixtures/operator-profiles-9b2b8ec2.json`. Partial, mixed-version and
expanded historical maps are refused. All key, client, slot, lifetime, request
and authority checks remain active. New issuance and default capability
validation still require the current exact map. Never rewrite an original
preparation or add an old-SDK custody path to repair SDK compatibility.

This procedure installs no model attention, autonomous peer reply, inbox reader
or scheduler. Existing human authorization covers the finite deployment; it
adds no repeated approval or new identity ceremony.

## Resume a missing observation or retained intake

`systemctl is-active` proves unit state, not socket readiness or successful native
startup. Await the selected sockets, then use the current authenticated base and
group APIs with their connected-process observer and the existing loaded verifier.
Resume a missing observation without repeating a completed lifecycle transition.
Do not reconstruct archived pair enrollment to observe a selected membership group.
A scoped maintenance driver restores every service it paused on success or failure.

When signed intake is already committed, recover the original retained operation
under exclusive native runtime ownership. `GroupMessaging.reconcile_intake` is a
finite technical operation: an expired control can retain its historical ACK and
project its verified receipt without network egress, new message IDs or models.
Native intake, retained control and signed semantic completion remain distinct.

Use the receiving deployment's actual composition. A dual base/group host loads
its closed base controller first, then its independently signed application via
`chat_host.application_view`; the group's proof key cannot authenticate the base
catalogs. The current standalone `operator_messaging reconcile-intake` command
uses one visibility factory and is not a qualified recovery command for that dual
profile. Reuse the host's supported composition under the writer lock rather than
loading a second runtime beside its daemon. Local recovery of an expired control
does not prove that the original live HTTP ACK failure has been corrected.

The receiver retains authenticated intake failures as a closed diagnostic code
and stage in its existing transport-diagnostics sidecar. Stages distinguish
admission verification, the opaque ACK transaction and the signed ACK record.
These local observations neither change the wire reply nor prove remote delivery;
unknown exception text is never retained and a diagnostic-write failure does not
replace the original intake result.

## Bounded local completion and transport retries

Ledger and its CommunicationStore views share one per-path storage gate through
transaction close and pending-sidecar cleanup. Other Ledger operations, including
read APIs that initialize retained metadata, use that same gate. Completion carries
its original monotonic deadline into local storage; this does not hold a lock over
network effects. Native immutable egress callbacks use their explicit read-only
connections outside the gate.

An automatic completion retries proved SQLite BUSY/LOCKED, including beneath the
known retained-intake verification wrapper. Unknown errors, authority failures and
other wrappers remain terminal; a transient local storage deadline is not a signed
receipt rejection. Closed diagnostics distinguish these outcomes without retaining
exception text.

The original data fanout permits at most three attempts for connection failure or
timeout, using the exact retained request bytes, identifiers, route and original
carrier/deadline. A verified retained ACK prevents another network release.
Authority and current reader readiness are checked again before every write.
Expired inspection and exact later observation never create another send. This is
finite technical transport work, not inbox attention or autonomous model activity.
# Body routes after admission or host relocation

Signed membership/Root admission authorizes a body; it does not supply its HTTP
route. The group's existing application roster supplies transport providers.
Reader validity proofs establish a compatible loaded receiver, not an address.
Before claiming a new or moved body is reachable, resolve its actual selected
intake and current host from the receiving bindings and Shared Resources.

Under the quiesced native writer, use
`operator_messaging.reconfigure_group_routes(runtime, app_directory, roster,
expected_application_sha256=..., installation=...)`. It preserves the existing
client, stores/history, authorities, signed membership and transport keys. Existing
body rows may change endpoint only; an added body must be active under an already
pinned being and reuse that being's existing transport material. Give distinct
body routes distinct provider/route/key reference identifiers even when a being
consciously retains the same key bytes. This is group maintenance, never per-pair
enrollment or another group.

Freeze the predecessor digest and desired roster in the owning maintenance
operation. Exact retry recovers the same signed metadata generation after a lost
publication return; it neither remints messages nor retransmits uncertain sends.
The optional visibility installation is reissued over its unchanged disclosure,
destination, acceptance, secret references and qualification. Then advance the
Cluster signed group selector under the same writer through its maintained
`republish_group_selection` operation. Restart only the selected Matrix process,
qualify its actual current identity/application/process, and select the current
reader cohort before checking real signed receiving delivery. Preserve native
model sessions, bot consumers and all original stores. A new body's first group
application uses the existing `prepare`/visibility publication path and approved
membership; do not copy another body's client or writable stores as its identity.

For first native base hosting, initialize its closed visibility catalogs through
the existing explicit catalog migration before adopting its owner visibility.
An uninitialized catalog is different from a corrupt existing history: never
delete an existing journal to force a first-install path.
