# M0 (#584): tribe reader selection and restoration, reproduced

Status: this records how the code behaves today. Nothing was changed in production. No
service was restarted, no state under `~/.local/state` was written, and no message was sent.

## 1. Deployed source on ITACA

The evidence was collected read-only on 2026-12-02 from `/proc/<pid>/cmdline`, the SDK
`installation.json` files and `git hash-object`.

| Process (ITACA) | Interpreter / import root | daimon_matrix source |
|---|---|---|
| `clusterctl.onboarding_source` (tribe receiving source), launched by `clusterctl.rebirth_host` for the CompAII codex body (pid 1683424) and the standalone claude tribe (pid 1682363) | SDK `27e82a96…8ada0`, `runtime-imports/daimon_matrix` | **`e7e5822d187adb3a519ab5750d7161a4749f052a`** ("Keep private sibling regression fixtures type-safe", 2026-11-28) |
| `onboarding_foundation_native` / `onboarding_owner_client` MCP clients | SDK `cffa95c2…` / `470b7463…` | `9296fd47` (2026-11-04); this is client-side and is not the reader gate |
| `clusterctl.matrix_host` (5 embodiments) | `daimon-cluster/.venv` site-packages | `017e5516` (2026-10-29, direct_url.json) |

The evidence for the selected tribe source:
- `sdk/27e82a96…/installation.json` contains `"matrix_commit": "e7e5822d…"`.
- The process's `sys.path` puts the code dir first. That code dir has no `daimon_matrix`
  package, so `daimon_matrix` resolves from `runtime-imports`.
- `git hash-object runtime-imports/daimon_matrix/messaging.py` gives `20f6da48…`, which is
  equal to `e7e5822d:src/daimon_matrix/messaging.py`. The blob was introduced by `2acb690`
  / `2821bf0` (#551). origin/main (`352c53b`) still has the same messaging.py blob.
- `diff -rq` of `git archive e7e5822d src/daimon_matrix` against the deployed
  `runtime-imports/daimon_matrix` reports no differences: the tree is identical.

The `matrix_host` copy (`017e5516`) has `initialize_reader_recovery` but does **not**
have `_compatible_reader_boot`. That function was added in `67a6123` on 2026-11-09. In that
copy any package or import fingerprint change counts as an incompatible boot (case 2).
Whether `matrix_host` actually composes a controlled tribe group is a **hypothesis**; it was
not verified.

Worktree: `/srv/development/debian/worktrees/daimon-matrix-m0`, branch
`m0/reproduce-reader-failures`, based on `e7e5822d`.

## 2. Mechanism (current code)

- `MandatoryEgressController.register_reader_channel` (native_egress.py) starts every
  process with phase `unselected`. A restarted compositor never inherits a positive
  selection from memory.
- `GroupMessaging.initialize_reader_recovery` (messaging.py) runs once at a qualified
  serving boot. It builds `_reader_boot_binding(base, app, controller descriptor,
  credential_id)` and delegates to `native_egress.initialize_reader_recovery`. That step
  reads the signed journal head (`TribeRecordStore.reader_control_head`). It then either
  rebinds the latest positive `select` (`action=rebound`) or consumes it
  (`action=invalidate`).
- Sending: `GroupMessaging.send` (and `_transmit` / `authorize_write`) calls
  `_direct_ready`, which calls `egress.reader_ready("tribe", row, required_wire,
  required_authority_epochs)`. When that returns False, `_record_reader_block` writes the
  diagnostic `tribe_reader_unconfirmed`, and `inspect()` reports the leg as
  `blocked` / `not-attempted`.
- The only enable path is the owner RPC `runtime.reader-selection`
  (`service._reader_selection` → `select_readers`). It must be a revoke followed by a
  select of the same operation, with head CAS and roster CAS. On the Cluster side it is
  issued by `clusterctl/onboarding_receiving_update.py` and
  `clusterctl/onboarding_owner_control.py`, which I only read. No Matrix code selects on
  its own.

## 3. Cases → predicate → observed → recovery

Test file: `tests/test_m0_reader_reproduction.py`. Each test asserts what the code does
today, and its docstring names the predicate.

### Case 1: compatible restart (only package/import fingerprints change)

| Sub-case | Predicate | Observed | Recovery |
|---|---|---|---|
| Same package, new process | `native_egress.initialize_reader_recovery`: `latest["binding_sha256"] == sha256(binding)` (process ids are stripped) | `recovered`, reader ready | **Works** |
| Only the six SOFTWARE keys change | `messaging._compatible_reader_boot`: `effective(previous) == effective(binding)` once `code_digest, sdk_digest, matrix_commit, matrix_wheel_sha256, import_context_sha256, import_files_sha256` are masked | `rebound`, `recovered`, reader ready | **Works** |
| v1 reader whose `expires_at_ms` has passed | `initialize_reader_recovery`: `any(not validity_contains(_reader_validity(row), clock))` → `NativeEgressError("reader_recovery_incompatible")` → `action=invalidate` | `invalidated`; boot **continues**; all readers not ready | **Fails.** Needs a fresh owner revoke+select. Every v1 selection ends up this way, because v1 rows are always finite. |
| Package change that also changes `qualified_startup.reader` / `interpreter` / `runtime_bundle_sha256` / `application_sha256` / `config_sha256` / `publication_sha256` | `_compatible_reader_boot`: `effective(previous) != effective(binding)` | incompatible → invalidated | **Fails.** It is a **hypothesis** that real package-only upgrades change `describe_reader()` or the application digests; this was not verified. |
| Loader adds one base/app field | `_compatible_reader_boot`: `set(prior[name]) != set(boot[name])`. Also `GroupMessaging.initialize_reader_recovery` does a bare `return` when field sets differ | incompatible; or recovery is silently not attached | **Fails** on schema growth |

### Case 2: incompatible boot binding (controller, credential or contract changed)

- Predicate: `_compatible_reader_boot` rebuilds the prior binding with the **current**
  controller/credential. The result has `sha256 != latest["binding_sha256"]`, or the reader
  contract differs, so it returns False. Then `native_egress.initialize_reader_recovery`
  sees `not same_binding`, raises `reader_recovery_incompatible` and appends
  `action=invalidate`.
- Observed: `reader_recovery_status = invalidated`. Startup does **not** fail. Every
  `reader_ready` is False, so every send is blocked with `tribe_reader_unconfirmed`.
- The invalidation is consumed: rolling back to the original package gives
  `latest.action == invalidate` → `disabled`. Nothing searches backwards for an older
  intent.
- Recovery **works only** through a fresh owner `runtime.reader-selection`. A select
  without a revoke first fails with `reader_revocation_required`. After revoke+select the
  new control is journaled with the new binding, and the next restart recovers.

### Case 3: body that never received a reader selection

- Predicate: `native_egress.initialize_reader_recovery`: `load()` returns None, so the
  process records startup_complete with status `unselected` and the phase stays
  `unselected`. After that, `reader_ready`: `selected.phase == "select"` is False for
  every row. In `GroupMessaging.send`, `(destination is not None or
  self.controlled_readers) and not self._direct_ready(row, requirements)` is True, so
  `_record_reader_block` writes `tribe_reader_unconfirmed`.
- Observed (reproduced end to end with the real two-lane GroupMessaging fixture,
  `controlled_readers=True`): every remote leg is `blocked` / `not-attempted` /
  `last_failure.code = tribe_reader_unconfirmed`. The message is still authored durably,
  and the receiver gets nothing. Restarts do not change this. In the controller fixture,
  six synthetic bodies are all not ready.
- A related silent path: if the loaded base/app shape does not match exactly,
  `GroupMessaging.initialize_reader_recovery` returns without attaching recovery
  (`reader_recovery_status.supported = False`, state `unavailable`). Any later control
  then exists only in process memory and is lost at the next restart.
- Recovery: **none inside Matrix.** It needs an explicit Cluster owner revoke+select.
- The 2026-12-01 production incident (six bodies on one host, every recipient
  `tribe_reader_unconfirmed`) matches this case. Cases 1 (expiry), 2 and 4 (roster
  growth) end in the same blocked state, though, so attributing the incident to case 3 is a
  **hypothesis**. To tell them apart, read each body's
  `runtime.status {view: receiving}` → `reader_recovery_status.state` and its journal
  head `action`:
  - `unselected`, no head → case 3
  - `invalidated` or `disabled` with head `invalidate` → case 1-expiry, 2 or 4
  - `unavailable` → the shape gate refused

### Case 4: newly added body

| Sub-case | Predicate | Observed | Recovery |
|---|---|---|---|
| Live process, vector selected before the body joined | `reader_ready`: `any(reader[k] == row[k] for being_ref/embodiment_id/credential_id)` over the **fixed** selected vector | New body not ready (blocked); existing body ready | Fails for the new body only |
| Extending the vector | `_select_readers_locked`: `phase == "select" and previous.phase != "revoke"` → `reader_revocation_required` | Needs revoke(all) then select(all). **Everyone** is blocked during the window | Works, but disrupts everyone |
| Roster grows, then any selected body restarts | `initialize_reader_recovery` calls `authorization(latest["roster_sha256"])` = `GroupMessaging.selection_authorization`. `_receiving_roster` digests the whole audience (a row per member embodiment), which raises `ValueError("reader_roster_conflict")`; that is classified incompatible → `action=invalidate` | **All** of that body's readers are invalidated | **Fails for every body.** Each restarted body needs a fresh owner control. The roster digest was verified by reading the code; the test simulates the roster change. |
| The new body's own process | Same as case 3 (empty journal → `unselected`) | Its sends are blocked to every recipient | Owner control only |

## 4. Constraints for the replacement mailbox (#585)

These are the behaviours the current design shows that a replacement must avoid:

1. **Delivery must not depend on a per-process, operator-issued enable.** Today a fresh
   body, and any body after an invalidation, is silent until an external Cluster RPC runs
   revoke+select. Mailbox acceptance should come from durable signed membership plus the
   recipient's own durable intake. It should not come from a sender-side vector held in
   memory.
2. **Membership growth must not invalidate everyone.** A whole-audience `roster_sha256`
   CAS at boot turns "one body joined" into "every restarted body is disabled". Adding a
   member should be monotonic and per-recipient.
3. **One invalidation must not become a permanent tombstone.** A consumed `invalidate`
   cannot be undone even by rolling back to the exact prior software. A replacement needs a
   recovery path that is supported and does not depend on a separate controller run.
4. **A failed predicate must not leave the body looking healthy.** Boot continues while
   readers are disabled, and the shape gate can skip recovery with a bare `return`. Both
   should be visible states that are surfaced, not just a per-leg diagnostic.
5. **Do not tie restoration to exact field sets or to every startup fingerprint.** Exact
   `set(...) ==` checks and a short SOFTWARE mask make schema growth and ordinary
   upgrades incompatible. Separate identity/authority (must match) from software
   provenance (recorded only).
6. **Do not let time-bounded v1 rows define standing intent.** Finite expiry quietly
   expires the whole selection at the next restart.
7. **Do not require a global revoke window to change one recipient.** Adding or removing
   one body should touch only that body's state.
8. **Keep one error code per cause.** `tribe_reader_unconfirmed` currently covers
   never-selected, expired, invalidated, roster-conflict and not-in-vector, which is why the
   production incident cannot be attributed from the code alone.

## 5. Reproduction

```
cd /srv/development/debian/worktrees/daimon-matrix-m0
PYTHONPATH=src /home/debian/Projects/daimon-matrix/.venv/bin/python -m unittest tests.test_m0_reader_reproduction -v
```
Result: 15 tests, OK. Each test passes by asserting the current behaviour, including the
failing paths. The development venv has no pytest, so unittest is used. The new file
imports `src` modules, `tests.reader_fixtures` and, for the end-to-end case, the existing
`tests.test_group_messaging_runtime` fixture. It is not part of the installed-wheel or
conformance test sets.


## 5. Heartbeat attention (DaimonApp), finite and continuous

Read on DaimonApp `origin/master` (2026-12-02), `src/store/heartbeat/producer.rs`.
Each stop is named by its predicate in `heartbeat_begin_check`
(the check-admission guard around line 1160) and `compact_resolved_on`.

| Case | Predicate | Result today |
|---|---|---|
| Finite contract expiry | `!continuous_on(..) && (now >= contract.expires_at_unix_ms \|\| checks >= contract.max_checks)` | Checks stop by design. This is the budget the messaging plan removes (60 s, no budgets/expiry). The 2026-11-07 expiry and the last heartbeat turn on 2026-11-27 came from this and the next row. |
| Return queue at capacity, continuous | `native_returns.len() >= metadata_limits(..).0` | Was a silent stall since 2026-11-27 (one pending `retained_unsent` held compaction; terminal unreported outcomes never retired). Fixed in DaimonApp #1241 (merged 2026-12-01): at capacity compaction retires oldest terminal entries and logs an error. Regression: `continuous_retirement_keeps_unresolved_originals_and_rejects_old_page_replay`. |
| Return queue at capacity, finite | same predicate; `compact_resolved_on` returns early when `!continuous_on(..)` | Still stops: finite mode never compacts, so a full queue refuses every check until the contract is renewed. Logged as an error since #1241, not recovered. |
| Attempted-source set full | `seen.len() >= 256` | Both modes stop admitting checks; continuous mode prunes `seen` only inside `compact_resolved_on`, so a held compaction (unresolved execution) keeps it full. |
| One unresolved execution | `executions::unresolved_on(human, entry)` | Holds both new checks and compaction until it resolves. Correct for one-at-a-time attention; no alert if it never resolves (the plan's "loop stopped > 3 min" alert covers this). |

What M2 (#586) must not repeat: a budget or expiry on message attention, a queue whose
retirement depends on a mode, a stop that only logs, and a single held entry that stops
all intake. Mail intake in the mailbox (#585) is independent of this loop.

