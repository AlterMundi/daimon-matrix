"""M0 (#584): reproduce tribe reader selection/restoration outcomes before the refactor.

These fixtures run the CURRENT reader gate code (deployed on ITACA as
daimon_matrix at e7e5822d, SDK 27e82a96...) against minimal fakes: a real
TribeRecordStore journal with an HMAC stand-in signer, the real
MandatoryEgressController (synthetic Telegram transport), the real
messaging._reader_boot_binding/_compatible_reader_boot helpers and, for the
end-to-end send case, the existing two-lane GroupMessaging fixture.

Each test asserts what the code does TODAY, including failures. Its docstring
names the deciding predicate as  module.function: condition -> code.
Nothing here contacts a network, a model, Telegram or a deployed service.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import tempfile
import time
import unittest
import uuid
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

from daimon_matrix.canonical import canonical_bytes
from daimon_matrix.messaging import _compatible_reader_boot, _reader_boot_binding
from daimon_matrix.messaging_store import TribeRecordStore
from daimon_matrix.native_egress import NativeEgressError, synthetic_visibility
from tests.reader_fixtures import reader, reader_v2

SOFTWARE = (
    "code_digest",
    "sdk_digest",
    "matrix_commit",
    "matrix_wheel_sha256",
    "import_context_sha256",
    "import_files_sha256",
)


def budget() -> int:
    return time.monotonic_ns() + 5_000_000_000


def sha(value: object) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def loaded_boot(*, software: str = "1", process: int = 100) -> dict:
    """Shape-complete loaded base/application documents (closed field sets)."""
    startup = {
        "schema": "cluster-onboarding-loaded-startup/v1",
        "interpreter": {"implementation": "cpython", "version": [3, 13, 5]},
        "reader": {"contract": {"wire_read": ["dm.tribe.conversation/v1"]}},
        "isolated": True,
        "no_site": True,
        "no_bytecode": True,
        "process_id": process,
        "startup_instance_id": str(uuid.UUID(int=process)),
        **{key: software * (40 if key == "matrix_commit" else 64) for key in SOFTWARE},
    }
    base = {
        "schema": "dm.runtime.loaded-base/v1",
        "runtime_id": "runtime:synthetic",
        "local_origin": {"body_ref": "body:synthetic"},
        "runtime_bundle_sha256": "2" * 64,
        "startup": {"mode": "owner"},
        "qualified_startup": startup,
        "authority_epoch": {"manifest": "3" * 64},
        "state_root_identity": {"inode": 1},
        "stores": {"tribe": "4" * 64},
        "process_id": process,
        "process_instance_id": str(uuid.UUID(int=process + 1)),
    }
    app = {
        "schema": "dm.runtime.loaded-application/v1",
        "loaded_base_sha256": sha(base),
        "loaded_view_sha256": "5" * 64,
        "reader_gates": {},
        "application_sha256": "6" * 64,
        "config_sha256": "7" * 64,
        "publication": {"generation": 1},
        "publication_sha256": "8" * 64,
        "stores": {},
        "shared_stores": {},
        "shared_relationships": {},
        "communication_store_role": "owner",
        "tribe": {"tribe_ref": "tribe:synthetic"},
        "visibility": {"policy": "9" * 64},
        "authorities": {},
    }
    return {"base": base, "application": app}


CONTROLLER = {"client_id": "receiving-controller", "key": "k" * 64}
CREDENTIAL = "credential:synthetic"


def binding_for(boot: dict, *, controller=CONTROLLER, credential=CREDENTIAL) -> dict:
    return _reader_boot_binding(
        boot["base"], boot["application"], controller, credential
    )


class ReaderJournal(unittest.TestCase):
    """Real signed reader-control journal and controller; only the roster is faked."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.now = 1_000
        self.roster = "b" * 64

        def sign(value):
            return hmac.digest(b"m0-record-key", canonical_bytes(value), "sha256").hex()

        def verify(value, binding):
            if not hmac.compare_digest(sign(value), binding):
                raise ValueError("synthetic_binding_invalid")

        self.records = TribeRecordStore(
            Path(self.directory.name) / "records.db",
            sign=sign,
            verify=verify,
            clock=lambda: self.now,
            cache_reader_bindings=True,
        )

    def authorized(self, expected, *, readers=None):
        # Stand-in for GroupMessaging.selection_authorization's roster CAS:
        # roster_sha256 there digests the whole verified audience.
        if expected != self.roster:
            raise ValueError("reader_roster_conflict")
        return nullcontext()

    def boot_controller(self, boot: dict, binding: dict, *, compatible=True):
        """Exactly what GroupMessaging.initialize_reader_recovery delegates."""
        controller = synthetic_visibility(clock=lambda: self.now)
        controller.register_reader_channel("tribe", "0" * 64, controlled=True)
        controller.initialize_reader_recovery(
            "tribe",
            binding=binding,
            boot=boot,
            load=self.records.reader_control_head,
            append=self.records.append_reader_control,
            authorization=self.authorized,
            compatible_binding=(
                (lambda latest: _compatible_reader_boot(latest, boot, binding))
                if compatible
                else None
            ),
        )
        return controller

    def command(self, controller, *, phase="revoke", readers=None, operation=None):
        current = controller.reader_snapshot("tribe", deadline_ns=budget())
        typed = bool(readers) and readers[0].get("schema") == "dm.receiving.reader/v2"
        return {
            **({"schema": "dm.runtime.reader-selection/v2"} if typed else {}),
            "process_instance_id": current["process_instance_id"],
            "channel_id": "tribe",
            "expected_head": current["head"],
            "operation_id": operation or current["operation_id"] or str(uuid.uuid4()),
            "release_digest": "a" * 64,
            "phase": phase,
            "readers": readers or [],
        }

    def control(self, controller, value):
        """The owner runtime.reader-selection effect (service._reader_selection)."""
        return controller.select_readers(
            value,
            request_sha256=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
            deadline_ns=budget(),
            recovery_roster_sha256=self.roster,
        )

    def select(self, controller, readers):
        """The only supported enable path: revoke, then select, same operation."""
        self.control(controller, self.command(controller))
        self.control(
            controller, self.command(controller, phase="select", readers=readers)
        )

    def head_action(self):
        return self.records.reader_control_head("tribe")["action"]


class Case1CompatibleRestart(ReaderJournal):
    """A restart that changes only package/import fingerprints."""

    def test_software_only_change_is_compatible_and_restores_the_reader(self):
        """WORKS. messaging._compatible_reader_boot: prior boot key sets equal,
        binding_sha256 reconstructs with CURRENT controller/credential, and
        effective(previous) == effective(binding) after removing the six SOFTWARE
        keys -> True; native_egress.initialize_reader_recovery then appends
        action='rebound' and sets phase='select' (status 'recovered')."""
        boot1 = loaded_boot(software="1", process=100)
        first = self.boot_controller(boot1, binding_for(boot1))
        self.select(first, [reader_v2()])
        self.assertTrue(first.reader_ready("tribe", reader_v2()))

        boot2 = loaded_boot(software="2", process=200)
        binding2 = binding_for(boot2)
        latest = self.records.reader_control_head("tribe")
        self.assertNotEqual(latest["binding_sha256"], sha(binding2))
        self.assertTrue(_compatible_reader_boot(latest, boot2, binding2))
        second = self.boot_controller(boot2, binding2)
        self.assertTrue(second.reader_ready("tribe", reader_v2()))
        self.assertEqual(second.reader_recovery_status("tribe")["state"], "recovered")
        self.assertEqual(self.head_action(), "rebound")

    def test_same_package_restart_needs_no_compatibility_callback(self):
        """WORKS. native_egress.initialize_reader_recovery:
        latest['binding_sha256'] == sha256(binding) (process ids are stripped by
        messaging._reader_boot_binding) -> same_binding without the callback."""
        boot1 = loaded_boot(process=100)
        first = self.boot_controller(boot1, binding_for(boot1), compatible=False)
        self.select(first, [reader_v2()])
        boot2 = loaded_boot(process=300)
        second = self.boot_controller(boot2, binding_for(boot2), compatible=False)
        self.assertTrue(second.reader_ready("tribe", reader_v2()))

    def test_v1_reader_expiry_is_consumed_even_on_a_compatible_restart(self):
        """FAILS (by design, but a production trap). native_egress.
        initialize_reader_recovery: any(not validity_contains(_reader_validity(row),
        clock)) -> NativeEgressError('reader_recovery_incompatible'), which the
        same function's except-branch converts into an appended action='invalidate'
        (status 'invalidated'). v1 rows always carry finite expires_at_ms, so every
        v1 selection becomes non-restorable once that instant passes, even if the
        software and binding are identical. Startup does NOT fail: the body serves
        with readers disabled."""
        boot1 = loaded_boot(process=100)
        first = self.boot_controller(boot1, binding_for(boot1))
        self.select(first, [reader()])  # v1: expires_at_ms=20_000
        self.now = 20_001
        boot2 = loaded_boot(software="2", process=200)
        second = self.boot_controller(boot2, binding_for(boot2))
        self.assertFalse(second.reader_ready("tribe", reader(expires_at_ms=10**12)))
        self.assertEqual(second.reader_recovery_status("tribe")["state"], "invalidated")
        self.assertEqual(self.head_action(), "invalidate")

    def test_non_software_startup_fields_are_not_relaxed(self):
        """FAILS when a package upgrade also changes the qualified reader
        description, interpreter or any application field. messaging.
        _compatible_reader_boot: effective(previous) != effective(binding) because
        only the six SOFTWARE keys of base.qualified_startup are masked. Whether a
        real package-only upgrade changes qualified_startup.reader
        (release_compatibility.describe_reader) or application_sha256/config_sha256
        is a HYPOTHESIS not verified here."""
        boot1 = loaded_boot(software="1", process=100)
        first = self.boot_controller(boot1, binding_for(boot1))
        self.select(first, [reader_v2()])
        latest = self.records.reader_control_head("tribe")
        for path, value in (
            (("base", "qualified_startup", "reader"), {"contract": {"v": 2}}),
            (("base", "qualified_startup", "interpreter"), {"version": [3, 14]}),
            (("base", "runtime_bundle_sha256"), "e" * 64),
            (("application", "application_sha256"), "e" * 64),
            (("application", "config_sha256"), "e" * 64),
            (("application", "publication_sha256"), "e" * 64),
        ):
            with self.subTest(path=path):
                boot2 = copy.deepcopy(loaded_boot(software="2", process=200))
                parent = boot2
                for key in path[:-1]:
                    parent = parent[key]
                parent[path[-1]] = value
                self.assertFalse(
                    _compatible_reader_boot(latest, boot2, binding_for(boot2))
                )

    def test_boot_with_a_new_field_is_incompatible(self):
        """FAILS on schema growth. messaging._compatible_reader_boot:
        set(prior[name]) != set(boot[name]) -> False, and GroupMessaging.
        initialize_reader_recovery itself returns silently (no recovery attached)
        if base/app/qualified_startup field sets are not exactly the expected ones.
        Any loader that adds one key therefore cannot restore older intent."""
        boot1 = loaded_boot(process=100)
        first = self.boot_controller(boot1, binding_for(boot1))
        self.select(first, [reader_v2()])
        latest = self.records.reader_control_head("tribe")
        boot2 = loaded_boot(software="2", process=200)
        boot2["base"]["relationship_authorities"] = {}
        self.assertFalse(_compatible_reader_boot(latest, boot2, binding_for(boot2)))


class Case2IncompatibleBootBinding(ReaderJournal):
    """controller descriptor / credential / contract changed between boots."""

    def _drift(self, **changes):
        boot1 = loaded_boot(process=100)
        first = self.boot_controller(boot1, binding_for(boot1))
        self.select(first, [reader_v2()])
        boot2 = loaded_boot(software="2", process=200)
        if "reader_contract" in changes:
            boot2["base"]["qualified_startup"]["reader"] = changes.pop(
                "reader_contract"
            )
        return self.boot_controller(boot2, binding_for(boot2, **changes))

    def test_changed_controller_credential_or_contract_invalidates_on_boot(self):
        """FAILS (fail-closed). messaging._compatible_reader_boot: rebuilding the
        prior binding with the CURRENT controller/credential gives
        sha256 != latest['binding_sha256'] (or the contract differs) -> False;
        native_egress.initialize_reader_recovery: not same_binding ->
        NativeEgressError('reader_recovery_incompatible') -> append
        action='invalidate', status 'invalidated'. Boot continues and every
        reader_ready() is False until a new owner control."""
        for changes in (
            {"controller": {**CONTROLLER, "key": "z" * 64}},
            {"credential": "credential:renewed"},
            {"reader_contract": {"contract": {"wire_read": ["other/v1"]}}},
        ):
            with self.subTest(changes=sorted(changes)):
                self.setUp()
                current = self._drift(**changes)
                self.assertFalse(current.reader_ready("tribe", reader_v2()))
                self.assertEqual(
                    current.reader_recovery_status("tribe")["state"], "invalidated"
                )
                self.assertEqual(self.head_action(), "invalidate")

    def test_invalidation_is_consumed_and_not_undone_by_returning_to_old_boot(self):
        """FAILS permanently without a new control. native_egress.
        initialize_reader_recovery: latest['action'] == 'invalidate' -> status
        'disabled', startup_complete, no search backwards for older positive
        intent. Rolling back to the exact original package does not restore."""
        self._drift(credential="credential:renewed")
        boot1 = loaded_boot(process=400)
        rolled_back = self.boot_controller(boot1, binding_for(boot1))
        self.assertFalse(rolled_back.reader_ready("tribe", reader_v2()))
        self.assertEqual(
            rolled_back.reader_recovery_status("tribe")["state"], "disabled"
        )

    def test_recovery_path_is_a_fresh_owner_revoke_then_select(self):
        """WORKS. Only native_egress.select_readers (service.py
        runtime.reader-selection from the Cluster owner: onboarding_receiving_update
        / onboarding_owner_control) re-enables: revoke (head CAS), then select with
        the same operation. The new control is journaled with the NEW binding, so
        the next same-binding restart restores again."""
        current = self._drift(credential="credential:renewed")
        with self.assertRaisesRegex(NativeEgressError, "reader_revocation_required"):
            self.control(
                current, self.command(current, phase="select", readers=[reader_v2()])
            )
        self.select(current, [reader_v2()])
        self.assertTrue(current.reader_ready("tribe", reader_v2()))
        self.assertEqual(current.reader_recovery_status("tribe")["state"], "selected")
        boot3 = loaded_boot(software="2", process=500)
        restarted = self.boot_controller(
            boot3, binding_for(boot3, credential="credential:renewed")
        )
        self.assertTrue(restarted.reader_ready("tribe", reader_v2()))


class Case3NeverSelected(ReaderJournal):
    """A body whose controlled process never received runtime.reader-selection."""

    def test_empty_journal_boots_unselected_and_stays_unselected_across_restarts(self):
        """FAILS (the 2026-12-01 shape). native_egress.initialize_reader_recovery:
        load() is None -> startup_complete with status 'unselected' and phase
        stays 'unselected'; native_egress.reader_ready: selected.phase == 'select'
        is False for every row. No Matrix code path ever selects on its own."""
        boot = loaded_boot(process=100)
        for process in (100, 200, 300):
            controller = self.boot_controller(
                loaded_boot(process=process), binding_for(boot)
            )
            self.assertEqual(
                controller.reader_recovery_status("tribe")["state"], "unselected"
            )
            for body in range(6):
                self.assertFalse(
                    controller.reader_ready(
                        "tribe", reader_v2(embodiment_id=f"embodiment:{body}")
                    )
                )
        self.assertIsNone(self.records.reader_control_head("tribe"))

    def test_uncontrolled_loader_shape_silently_attaches_no_recovery(self):
        """FAILS silently. messaging.GroupMessaging.initialize_reader_recovery:
        base/app/qualified_startup field sets not exactly the expected ones ->
        bare 'return' (comment: historical loaders cannot advertise this feature).
        egress.reader_recovery_status -> supported False / 'unavailable'; any later
        control then lives only in process memory (not journaled)."""
        from daimon_matrix.messaging import GroupMessaging

        controller = synthetic_visibility(clock=lambda: self.now)
        controller.register_reader_channel("tribe", "0" * 64, controlled=True)
        group = SimpleNamespace(controlled_readers=True, egress=controller)
        service = SimpleNamespace(loaded_runtime=None, loaded_application=None)
        GroupMessaging.initialize_reader_recovery(group, service)
        self.assertEqual(
            controller.reader_recovery_status("tribe"),
            {
                "supported": False,
                "state": "unavailable",
                "eligible_until_ms": None,
                "revision": None,
                "record_sha256": None,
            },
        )


class Case3NeverSelectedSend(unittest.TestCase):
    """End to end: a controlled group send to members with no selected reader."""

    def setUp(self):
        from tests import test_group_messaging_runtime as group_fixtures

        self.fixture = group_fixtures.GroupRuntimeTests()
        self.fixture.controlled_readers = True
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_every_recipient_is_blocked_with_tribe_reader_unconfirmed(self):
        """FAILS. messaging.GroupMessaging.send recipient loop:
        (destination is not None or self.controlled_readers) and not
        self._direct_ready(row, requirements) -> self._record_reader_block(send_id,
        row) writes diagnostic code 'tribe_reader_unconfirmed' and skips the leg.
        GroupMessaging._direct_ready -> egress.reader_ready('tribe', row, ...) ->
        False because phase is 'unselected'. inspect() reports state 'blocked',
        attempt 'not-attempted'. The message itself is durably authored."""
        sender, receiver = self.fixture.groups
        self.assertTrue(sender.controlled_readers)
        arguments = self.fixture.direct_arguments(sender, receiver)
        arguments.pop("destination")
        result = self.fixture.send_and_settle(sender, **arguments)
        remote = [
            leg
            for leg in result["transport"]
            if (leg["being_ref"], leg["embodiment_id"])
            != (sender.lane.being_ref, sender.lane.local_embodiment_id)
        ]
        self.assertTrue(remote)
        for leg in remote:
            self.assertEqual(leg["state"], "blocked")
            self.assertEqual(leg["attempt_state"], "not-attempted")
            self.assertEqual(leg["last_failure"]["code"], "tribe_reader_unconfirmed")
        self.assertEqual(receiver.page(after=0, limit=10), [])
        self.assertIsNotNone(sender.records.get("native", arguments["send_id"]))


class Case4NewlyAddedBody(ReaderJournal):
    """A body added to the Tribe after the current reader vector was selected."""

    def setUp(self):
        super().setUp()
        self.old = reader_v2(embodiment_id="embodiment:existing")
        self.new = reader_v2(embodiment_id="embodiment:new")

    def test_live_vector_does_not_include_the_new_body(self):
        """FAILS for the new body only. native_egress.reader_ready:
        any(reader[k] == row[k] for being_ref/embodiment_id/credential_id) over
        the FIXED selected vector -> False; its legs are blocked with
        'tribe_reader_unconfirmed' while existing bodies keep working."""
        boot = loaded_boot(process=100)
        controller = self.boot_controller(boot, binding_for(boot))
        self.select(controller, [self.old])
        self.assertTrue(controller.reader_ready("tribe", self.old))
        self.assertFalse(controller.reader_ready("tribe", self.new))

    def test_adding_the_body_requires_a_revoke_window_for_everyone(self):
        """WORKS but disruptive. native_egress._select_readers_locked:
        value.phase == 'select' and previous.phase != 'revoke' ->
        'reader_revocation_required'. Extending the vector is revoke(all) then
        select(all): between the two controls the existing body is not ready."""
        boot = loaded_boot(process=100)
        controller = self.boot_controller(boot, binding_for(boot))
        self.select(controller, [self.old])
        with self.assertRaisesRegex(NativeEgressError, "reader_revocation_required"):
            self.control(
                controller,
                self.command(
                    controller,
                    phase="select",
                    readers=[self.old, self.new],
                    operation=str(uuid.uuid4()),
                ),
            )
        operation = str(uuid.uuid4())
        self.control(controller, self.command(controller, operation=operation))
        self.assertFalse(controller.reader_ready("tribe", self.old))  # window
        self.control(
            controller,
            self.command(controller, phase="select", readers=[self.old, self.new]),
        )
        self.assertTrue(controller.reader_ready("tribe", self.old))
        self.assertTrue(controller.reader_ready("tribe", self.new))

    def test_roster_growth_before_restart_invalidates_all_existing_readers(self):
        """FAILS for EVERY body. The journal retains roster_sha256 from selection
        time; at boot native_egress.initialize_reader_recovery calls
        authorization(latest['roster_sha256']) = GroupMessaging.
        selection_authorization, whose _receiving_roster digests the whole
        audience (one row per active member embodiment) -> ValueError
        'reader_roster_conflict' -> classified incompatible -> action='invalidate'.
        So enrolling one body (or any member manifest-epoch change) and then
        restarting any already-selected body disables all of its readers.
        (Roster digest covering per-embodiment rows: verified by reading
        messaging._receiving_roster, simulated here by changing the roster.)"""
        boot = loaded_boot(process=100)
        controller = self.boot_controller(boot, binding_for(boot))
        self.select(controller, [self.old])
        self.roster = "c" * 64  # a new body joined the verified audience
        restarted = self.boot_controller(loaded_boot(process=200), binding_for(boot))
        self.assertFalse(restarted.reader_ready("tribe", self.old))
        self.assertEqual(
            restarted.reader_recovery_status("tribe")["state"], "invalidated"
        )
        self.assertEqual(self.head_action(), "invalidate")

    def test_new_body_own_process_starts_like_case_3(self):
        """FAILS. A newly enrolled body's own controlled process has an empty
        journal: native_egress.initialize_reader_recovery load() is None ->
        'unselected', so its sends are blocked to every recipient until the
        Cluster owner issues revoke+select for it (Case 3)."""
        boot = loaded_boot(process=100)
        controller = self.boot_controller(boot, binding_for(boot))
        self.assertEqual(
            controller.reader_recovery_status("tribe")["state"], "unselected"
        )
        self.assertFalse(controller.reader_ready("tribe", self.old))


if __name__ == "__main__":
    unittest.main()
