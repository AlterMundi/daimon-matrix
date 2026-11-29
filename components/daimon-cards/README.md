# DaimonCards pilot

DaimonCards is the shared project-card writer proposed in
[Matrix #497](https://github.com/AlterMundi/daimon-matrix/issues/497). The Rust
crate accepts typed actions from a trusted host. The same writer handles
tool actions and actions translated from a human's A2UI surface.

A card belongs to a stable project UUID. Its immutable event records the
typed command, stable operation UUID, resulting revision, authenticated
actor and commit timestamp. SQLite atomically appends an event. Current
state is the latest event for that card. Reopen the same database to read
it, or export its events in revision order. Assignment compares the
expected revision. Exact retries of an accepted operation return the original
event under current write access. Use the project and card cursors to page
the current board and individual histories.

Git remains independent. A card links a repository UUID and full Git commit
ID. It can link several repositories, and the current view retains the latest
link per repository. The event history keeps earlier links. The host must use
its authorized project catalog to resolve a repository and verify the Git
object before claiming that the link is readable. A link alone grants no
repository access and makes no Git write.

The hosting adapter supplies `BoardAccess` from current authentication and
the project's sharing policy. It must resolve the actor and project on every
operation, including retries. Use a private owner-controlled directory and the
existing service backup path for SQLite. The browser and tool action envelopes
cannot choose their acting identity or project permission. The library adds
no new login, listener, model turn, background job or deployment.

The owner-side binary is a process adapter for an existing Node or Python
host. Launch `daimon-cards STORE` with one JSON request on standard input.
The authenticated host supplies `project`, `actor`, `can_write` and a typed
`input`. It never forwards a browser's or model's choice of identity or
permission. `apply` accepts a tool command. `apply_surface` resolves a
normalized A2UI event against the host's mounted card and passes the same
typed command to the writer. The response carries the canonical revision
or the conflict. `receipt` reads the current caller’s committed event by
operation ID under current project access. The owner retains the same operation ID when the outcome
is unconfirmed. Close standard input to finish each request.

### Projects without a forge

When the project has no existing issue tracker, use its shared DaimonCards
board as the issue writer. The typed `create_issue` action takes a title and a
plain-text description. Use a stable card UUID, an operation UUID and expected
revision zero for the first issue. An exact retry reads the original event.
The issue uses the board's existing assignment, state, Git links and receipt
operations. Questbook projects that same record and shows its description.
Existing missions and projects with an external tracker retain their writers.
Install the compatible reader and writer before creating the first issue in
a shared store. A rollback after issue creation must use a writer that
understands `create_issue` events, including when reverting the room UI.

### Holodeck questbook

Use `mount_questbook` with the current project and optional selected card and
list cursor. Omitting selection opens the first card on the requested page.
The spatial catalog presents available, active and completed quests, their
selected objective, and the actions that apply. A `select_quest` event changes
the host's selection. It writes no card event. The existing `claim` and
`done` surface actions map to `Claim` and `Complete`. Acceptance assigns the
actor and enters progress in one revision; completion requires an active card.
The Questbook also projects an `edit_title` action. The host keeps a local
draft and sends the normalized event with the selected card, observed revision
and proposed title. It maps to the same `EditTitle` command that the daimon tool
uses. Stale writes return a conflict. Holodeck refreshes the shared title while
retaining the draft for the human to review and submit.

The same commands work from a daimon tool. Use `require_world` to add an
objective before quest acceptance. The private `record_world` writer operation
credits a required objective after the owner verifies the original Room
command outcome and event. The ordinary `apply` route cannot record world
progress. Both ordinary completion and a direct status change to completed
require receipts for all required objectives.

The [Holodeck owner adapter](https://github.com/AlterMundi/holodeck/pull/40)
uses Home's project view and edit grants and reads the original Room outcome
for the authenticated actor. Its protected HTTP fixture credits a workshop
bridge objective and retains the credited result across Room reset without
re-executing the command.

The event model uses
[Lattice v2's event-system design](https://github.com/Stage-11-Agentics/lattice/blob/8736575d11853b1b90c4e49685747a53f13a9e6c/docs/architecture/event-system.md)
as a reference for attributed events and derived state. This cut uses SQLite
transactions directly. It does not include Lattice's Python task store or hooks.

## Verification

From the repository root:

```sh
cargo test --locked --manifest-path components/daimon-cards/Cargo.toml
DAIMON_CARDS_PROYECCION=/path/to/proyeccion \
  cargo test --locked --manifest-path components/daimon-cards/Cargo.toml --test shared_project
```

The test uses a local bare Git remote and two independent checkouts. It exercises
create and edit, concurrent claims from A2UI and a typed daimon command, linking
a real Git commit, status synchronization, reopen, exact retry and permission
boundaries. The optional Chromium check uses Proyección's existing
[A2UI 1.0 spatial catalog](https://github.com/AlterMundi/proyeccion/blob/ad1c9d3e92b4f50104d7e75c91c986209a2e5b9c/docs/holodeck-hud.md).
It obtains the human command from a rendered button, preserving the mounted
card and the observed revision through the writer. Refresh changes only the
shared data model. View selection and drafts stay with the host.

This fixture uses synthetic actor identities and a disposable story draft.
Live acceptance requires a real project with a reachable Git remote, the
existing signed host identity and grants, and the human and daimon views
attached to this same writer. Holodeck is the planned receiving projection
for a game or place under the project contract.

### DAC v0 reference surface

`createCardsDac` in `dac.mjs` mounts the manifest and four DAC routes below
an app base. Supply an async owner-side `resolveAccess(request, ref)` that
returns the current project grant and authenticated actor, or HTTP 401/403.
Supply `invoke` backed by the existing Cards process adapter and SQLite store.
The reference surface reads the title and status and permits `card.edit_title`
for an authorized writer. The surface, direct HTTP calls and native tools
all use the same Cards writer. A retained operation remains subject to
current write permission. The revision feed reads the writer's committed
history and closes when the current grant no longer authorizes the read.

The loopback test uses disposable SQLite, synthetic identities and the
[Proyección conformance suite](https://github.com/AlterMundi/proyeccion/pull/47).
Set `DAIMON_CARDS_BIN` to the built binary and `DAIMON_CARDS_PROYECCION`
to a Proyección checkout with dependencies installed. Set
`PROYECCION_CHROMIUM` to include the web mount and revocation journey.
Run `node --test components/daimon-cards/tests/dac_reference.mjs` from the root.
The browser journey requires the checkout with
[the DAC web mount](https://github.com/AlterMundi/proyeccion/pull/48).

A receiving host provides real authentication and current grants. Registry
binding, publication through Gateway, and Holodeck placement are part of the
receiving integration.
