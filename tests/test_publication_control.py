"""Owner publication control (#629): pause/status/resume, reconcile, loaded state.

Synthetic acceptance tests of AlterMundi/daimon-matrix#629 as amended:

1. pause and arrival races; an interruption between the mailbox write and the
   host's re-selection, in each direction, never serves the stale selection;
   offline recovery starts with the same pause and reports the loaded routes;
   the retired visibility installation stays byte-identical.
2. one named multipart group is reconciled on its original journal with
   per-part evidence, including an obligation of a retired producer.
3. the loaded state is reported per producer: a closed v4 view with echo, a
   genuinely closed base, a base with a loaded private pair and no default
   transport, and an unknown state; a stale loaded route is reported as is.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import time
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from daimon_matrix import mailbox as mailbox_module
from daimon_matrix import publication_control as pc
from daimon_matrix.canonical import b64url
from daimon_matrix.mandatory_echo import _hash
from daimon_matrix.native_egress import MandatoryEgressController, closed_visibility
from tests.test_dm022_ledger import RootLedgerFixture
from tests.test_mailbox import ChannelTests
from tests.test_mandatory_echo_integration import (
    POLICY,
    MandatoryEchoIntegrationTests,
)
from tests.test_operator_messaging import GroupMailboxMaintenanceTests

SURFACE = "https://fixture.example/interaction/"
AUDIENCE = ["human:telegram:1"]
RESOURCE = {"surface_ref": SURFACE, "audience": AUDIENCE}


class FakeJournal:
    """One owner conversation journal: commits, inspection and completion."""

    def __init__(self) -> None:
        self.committed: dict[str, dict[str, Any]] = {}
        self.sends: list[str] = []
        self.completions: list[str] = []
        self.confirmations: list[dict[str, str]] = []
        self.lose_ack_at: int | None = None
        self.fail_at: int | None = None
        self.inspect_fails = False

    def _proof(self, request: dict[str, Any]) -> bytes:
        return json.dumps(
            {
                "publication_id": request["publication_id"],
                "request_sha256": _hash(request),
            }
        ).encode()

    def send(self, request: dict[str, Any]) -> bytes:
        index = request["part_index"]
        if self.fail_at == index:
            raise ConnectionError("journal unavailable before commit")
        self.sends.append(request["publication_id"])
        self.committed[request["publication_id"]] = dict(request)
        if self.lose_ack_at == index:
            raise TimeoutError("acknowledgement lost after commit")
        return self._proof(request)

    def inspect_publication(self, request: dict[str, Any]) -> bytes:
        if self.inspect_fails or request["publication_id"] not in self.committed:
            raise TimeoutError("no proof")
        return self._proof(self.committed[request["publication_id"]])

    def prepare_publication_completion(self) -> None:
        return None

    def complete_publication(
        self, request: dict[str, Any], control: dict[str, Any]
    ) -> bytes:
        assert control["schema"] == "dm.visibility.publication-completion/v1"
        assert control["expires_at_ms"] - control["issued_at_ms"] <= 60_000
        self.completions.append(request["publication_id"])
        self.committed[request["publication_id"]] = dict(request)
        return self._proof(request)

    def confirm_publications(self, values: list[dict[str, str]]) -> None:
        self.confirmations.extend(values)


def _echo(socket: str, journal: FakeJournal) -> mailbox_module.JournalEcho:
    echo = mailbox_module.journal_echo(
        socket_path=socket, surface_ref=SURFACE, audience=AUDIENCE
    )
    echo.transport = journal
    return echo


def _view(egress: Any, *channels: Any, root: Path, name: str = "view") -> Any:
    """A served view as the status reads it: running objects only."""
    return SimpleNamespace(
        egress=egress,
        state_root=root,
        socket_path=root / f"{name}.sock",
        service=SimpleNamespace(
            loaded_application=None,
            messaging=(
                None
                if not channels
                else SimpleNamespace(
                    channels={f"c{i}": c for i, c in enumerate(channels)}
                )
            ),
        ),
    )


def _producer(view: dict[str, Any], name: str) -> list[dict[str, Any]]:
    return [item for item in view["producers"] if item["producer"] == name]


class EchoPublicationTests(unittest.TestCase):
    """A and B on the mailbox echo, with real mailbox stores."""

    setUp = ChannelTests.setUp
    tearDown = ChannelTests.tearDown

    def prepare(self, *, parts: int = 3) -> tuple[Any, FakeJournal]:
        self.root = Path(self.tmp.name) / "state"
        self.root.mkdir(mode=0o700)
        self.control = pc.PublicationControl(self.root)
        self.channel = self.channels["alice@host-a"]
        self.journal = FakeJournal()
        self.journals = {"/fixture/original.sock": self.journal}
        self.channel.echo = _echo("/fixture/original.sock", self.journal)
        self.channel.echo_transport_for = lambda path: self.journals[path]
        self.channel.publication_control = self.control
        self.text = "x" * (20 * parts - 25)
        part_chars = patch.object(mailbox_module, "ECHO_PART_CHARS", 20)
        part_chars.start()
        self.addCleanup(part_chars.stop)
        return self.channel, self.journal

    def job(self, text: str | None = None) -> str:
        send_id = str(uuid.uuid4())
        now = mailbox_module._now_ms()
        record = {"scope": "tribe", "text": self.text if text is None else text}
        self.assertTrue(
            self.channel.mailbox.echo_enqueue(
                send_id,
                record,
                now_ms=now,
                not_after_ms=now + mailbox_module.ECHO_LIFETIME_MS,
                destination=self.channel.echo.destination,
            )
        )
        return send_id

    def views(self) -> list[tuple[str, Any]]:
        return [
            (
                "view",
                _view(closed_visibility(clock=lambda: 0), self.channel, root=self.root),
            )
        ]

    def group(self, send_id: str) -> dict[str, Any]:
        job = self.channel.mailbox.echo_job(send_id)
        assert job is not None
        requests = mailbox_module.echo_requests(
            job["record"],
            not_after_ms=job["not_after_ms"],
            surface_ref=SURFACE,
            audience=AUDIENCE,
        )
        return {
            "send_id": send_id,
            "binding_sha256": requests[0]["binding_sha256"],
            "not_after_ms": job["not_after_ms"],
        }

    def test_pause_blocks_every_fresh_echo_and_reports_arrivals(self) -> None:
        channel, journal = self.prepare()
        before = self.job()
        # A send in progress at the writer boundary finishes before the pause
        # is taken; the pause then holds it without dropping it.
        entered, release = threading.Event(), threading.Event()

        def in_progress() -> None:
            with self.control.boundary:
                entered.set()
                release.wait(5)

        writer = threading.Thread(target=in_progress)
        writer.start()
        entered.wait(5)
        acquired: list[Any] = []
        pauser = threading.Thread(
            target=lambda: acquired.append(
                pc.pause(
                    self.control, self.views(), RESOURCE, "cutover-1", "operator:a"
                )
            )
        )
        pauser.start()
        time.sleep(0.1)
        self.assertEqual(acquired, [])  # waits for the in-progress send
        release.set()
        writer.join(5)
        pauser.join(5)
        self.assertTrue(acquired[0]["changed"])
        self.assertEqual(acquired[0]["writer"], "drained")

        channel._attempt_echo(before)
        arrived = self.job()
        channel._attempt_echo(arrived)
        self.assertEqual(channel.retry_echoes(), 2)
        self.assertEqual(journal.sends, [])
        for send_id in (before, arrived):
            job = channel.mailbox.echo_job(send_id)
            self.assertEqual((job["state"], job["attempts"]), ("pending", 0))
        status = pc.observe(self.control, self.views(), RESOURCE)
        by_id = {item["id"]: item for item in status["obligations"]}
        self.assertFalse(by_id[before]["arrived"])
        self.assertTrue(by_id[arrived]["arrived"])
        self.assertEqual(status["summary"]["pending"], 2)
        self.assertEqual(status["summary"]["arrived_while_paused"], 1)
        self.assertEqual(
            {part["evidence"] for part in by_id[arrived]["parts"]},
            {pc.NEVER_ATTEMPTED},
        )

        # Idempotent on its own cutover; any other cutover conflicts.
        self.assertFalse(
            pc.pause(self.control, self.views(), RESOURCE, "cutover-1", "operator:a")[
                "changed"
            ]
        )
        with self.assertRaisesRegex(pc.PublicationControlError, "pause_conflict"):
            pc.pause(self.control, self.views(), RESOURCE, "cutover-2", "operator:b")
        with self.assertRaisesRegex(pc.PublicationControlError, "pause_conflict"):
            pc.resume(
                self.control,
                self.views(),
                RESOURCE,
                "cutover-2",
                status["observation_sha256"],
            )
        # A later arrival makes the observation stale.
        self.job()
        with self.assertRaisesRegex(pc.PublicationControlError, "resume_stale"):
            pc.resume(
                self.control,
                self.views(),
                RESOURCE,
                "cutover-1",
                status["observation_sha256"],
            )
        self.assertIsNotNone(self.control.held(RESOURCE))
        fresh = pc.observe(self.control, self.views(), RESOURCE)
        self.assertTrue(
            pc.resume(
                self.control,
                self.views(),
                RESOURCE,
                "cutover-1",
                fresh["observation_sha256"],
            )["changed"]
        )
        self.assertEqual(channel.retry_echoes(), 3)
        self.assertEqual(len(journal.sends), 9)
        self.assertEqual(channel.mailbox.echo_job(before)["state"], "published")

    def test_pause_survives_restart_and_store_errors_fail_closed(self) -> None:
        self.prepare()
        pc.pause(self.control, self.views(), RESOURCE, "cutover-1", "operator:a")
        reopened = pc.PublicationControl(self.root)
        self.assertFalse(reopened.admits(RESOURCE))
        self.assertEqual(reopened.held(RESOURCE)["cutover_id"], "cutover-1")
        self.assertEqual(oct(reopened.path.stat().st_mode & 0o777), "0o600")
        other = {"surface_ref": SURFACE, "audience": ["human:other"]}
        self.assertTrue(reopened.admits(other))
        reopened.path.chmod(0o644)
        self.assertFalse(reopened.admits(other))

    def test_multipart_group_is_reconciled_on_its_original_journal(self) -> None:
        channel, journal = self.prepare(parts=3)
        send_id = self.job()
        other = self.job(text="y" * 30)
        journal.lose_ack_at = 1
        channel._attempt_echo(send_id)
        job = channel.mailbox.echo_job(send_id)
        self.assertEqual((job["state"], job["error"]), ("pending", "TimeoutError"))
        journal.lose_ack_at = None
        self.assertEqual(len(journal.sends), 2)

        pause = pc.pause(
            self.control, self.views(), RESOURCE, "cutover-1", "operator:a"
        )
        status = {item["id"]: item for item in pause["obligations"]}
        self.assertEqual(
            [part["evidence"] for part in status[send_id]["parts"]],
            [pc.PROVEN, pc.UNCERTAIN, pc.NEVER_ATTEMPTED],
        )
        group = self.group(send_id)
        with self.assertRaisesRegex(pc.PublicationControlError, "pause_required"):
            pc.reconcile(
                self.control,
                self.views(),
                RESOURCE,
                "cutover-2",
                producer=pc.PRODUCER_ECHO,
                group=group,
            )
        # No proof: uncertainty is kept, nothing is sent.
        journal.inspect_fails = True
        result = pc.reconcile(
            self.control,
            self.views(),
            RESOURCE,
            "cutover-1",
            producer=pc.PRODUCER_ECHO,
            group=group,
        )
        self.assertEqual(result["reason"], "uncertain_parts")
        self.assertEqual(len(journal.sends), 2)
        journal.inspect_fails = False
        # The inspection proves part 1; the completion opens only after the
        # original deadline.
        result = pc.reconcile(
            self.control,
            self.views(),
            RESOURCE,
            "cutover-1",
            producer=pc.PRODUCER_ECHO,
            group=group,
        )
        self.assertEqual(result["reason"], "completion_not_open")
        self.assertEqual(
            [part["evidence"] for part in result["parts"]],
            [pc.PROVEN, pc.PROVEN, pc.NEVER_ATTEMPTED],
        )
        late = group["not_after_ms"] + 1
        with patch.object(mailbox_module, "_now_ms", return_value=late):
            result = pc.reconcile(
                self.control,
                self.views(),
                RESOURCE,
                "cutover-1",
                producer=pc.PRODUCER_ECHO,
                group=group,
            )
        self.assertIsNone(result["reason"])
        self.assertTrue(result["settled"])
        self.assertEqual(len(journal.sends), 2)  # no fresh commit of any part
        self.assertEqual(len(journal.completions), 1)
        self.assertEqual(len(journal.confirmations), 3)
        self.assertTrue(all(part["confirmed"] for part in result["parts"]))
        # Settled: repeating does nothing; the other group stays paused.
        again = pc.reconcile(
            self.control,
            self.views(),
            RESOURCE,
            "cutover-1",
            producer=pc.PRODUCER_ECHO,
            group=group,
        )
        self.assertTrue(again["settled"])
        self.assertEqual(len(journal.completions), 1)
        self.assertEqual(len(journal.confirmations), 3)
        channel.retry_echoes()
        self.assertEqual(channel.mailbox.echo_job(other)["attempts"], 0)
        self.assertEqual(len(journal.sends), 2)

    def test_a_never_attempted_anchor_is_left_unsent(self) -> None:
        self.prepare()
        send_id = self.job()
        pc.pause(self.control, self.views(), RESOURCE, "cutover-1", "operator:a")
        late = self.group(send_id)["not_after_ms"] + 1
        with patch.object(mailbox_module, "_now_ms", return_value=late):
            result = pc.reconcile(
                self.control,
                self.views(),
                RESOURCE,
                "cutover-1",
                producer=pc.PRODUCER_ECHO,
                group=self.group(send_id),
            )
        self.assertEqual(result["reason"], "anchor_never_attempted")
        self.assertEqual((self.journal.sends, self.journal.completions), ([], []))

    def test_retired_destination_is_reconciled_only_on_its_original_journal(
        self,
    ) -> None:
        channel, original = self.prepare(parts=3)
        send_id = self.job()
        original.lose_ack_at = 1
        channel._attempt_echo(send_id)
        original.lose_ack_at = None
        # The echo is switched to another journal of the same conversation.
        current = FakeJournal()
        self.journals["/fixture/current.sock"] = current
        channel.echo = _echo("/fixture/current.sock", current)
        with self.control.boundary:
            pass
        channel._attempt_echo(send_id)
        self.assertEqual(current.sends, [])
        pc.pause(self.control, self.views(), RESOURCE, "cutover-1", "operator:a")
        status = pc.observe(self.control, self.views(), RESOURCE)
        (item,) = [i for i in status["obligations"] if i["id"] == send_id]
        self.assertEqual(
            (item["state"], item["reason"]), ("unresolved", "destination_changed")
        )
        self.assertEqual(
            item["original_destination"]["socket_path"], "/fixture/original.sock"
        )
        (echo,) = _producer(status["views"][0], pc.PRODUCER_ECHO)
        self.assertEqual(echo["route"]["socket_path"], "/fixture/current.sock")
        late = self.group(send_id)["not_after_ms"] + 1
        with patch.object(mailbox_module, "_now_ms", return_value=late):
            result = pc.reconcile(
                self.control,
                self.views(),
                RESOURCE,
                "cutover-1",
                producer=pc.PRODUCER_ECHO,
                group=self.group(send_id),
            )
        self.assertTrue(result["settled"], result)
        self.assertEqual(len(original.completions), 1)
        self.assertEqual(len(original.sends), 2)
        self.assertEqual(len(original.confirmations), 3)
        self.assertEqual((current.sends, current.completions), ([], []))


class NativePublicationTests(unittest.TestCase):
    """A, B and C on the native controller, with real journals and receipts."""

    setUp = MandatoryEchoIntegrationTests.setUp
    _resolve = MandatoryEchoIntegrationTests._resolve
    _verify_owner = MandatoryEchoIntegrationTests._verify_owner
    _admit = MandatoryEchoIntegrationTests._admit

    def portable(self) -> tuple[Any, dict[str, Any]]:
        from tests.visibility_fixtures import JournalPublisher

        key = Ed25519PrivateKey.generate()
        publisher = JournalPublisher(self.path.with_name("journal.sqlite"), key)
        policy = {
            name: value
            for name, value in POLICY.items()
            if name not in {"bot_id", "chat_id", "topic_id"}
        }
        policy.update(
            schema="daimon-visibility-policy/v3",
            generation=2,
            publication={
                "kind": "conversation-journal/v1",
                "surface_ref": SURFACE,
                "audience": AUDIENCE,
                "receipt_key": b64url(key.public_key().public_bytes_raw()),
            },
        )
        self.compose(transport=publisher, policy=policy)
        return publisher, policy

    def compose(self, **changes: Any) -> None:
        values: dict[str, Any] = dict(
            policy=POLICY,
            proof_key=b"k" * 32,
            transport=self.transport,
            clock=lambda: self.now,
            catalog_mode="synthetic",
            installation_digest="1" * 64,
            owner_actor="dm:being:owner",
            verify_owner_binding=self._verify_owner,
            mirror_sibling_conversations=True,
        )
        values.update(changes)
        self.controller = MandatoryEgressController(**values)
        self.controller.register_catalog(
            catalog_id="integration-native",
            path=self.path,
            resolve=self._resolve,
            authorize=lambda _binding: self.current,
        )
        for path in ("peer-converse-request", "peer-converse-response"):
            self.controller.register_path(path, "integration-native")
        self.root = Path(self.temporary.name) / "state"
        self.root.mkdir(mode=0o700, exist_ok=True)
        self.control = pc.PublicationControl(self.root)
        self.controller.attach_publication_control(self.control)

    def views(self) -> list[tuple[str, Any]]:
        return [("base", _view(self.controller, root=self.root))]

    def test_paused_native_route_queues_and_one_group_reconciles(self) -> None:
        publisher, _policy = self.portable()
        # The production clock: arrivals are compared with the pause time.
        self.now = time.time_ns() // 1_000_000 - 1_000
        publisher.lose_ack = True
        ambiguous = self._admit("ambiguous", path_id="peer-converse-request")
        self.assertEqual(self.controller.advance_one(ambiguous)["state"], "ambiguous")
        publisher.lose_ack = False
        pc.pause(self.control, self.views(), RESOURCE, "cutover-1", "operator:a")
        self.now += 2_000
        queued = self._admit("queued", path_id="peer-converse-response")
        self.assertEqual(self.controller.advance_one(queued)["state"], "queued")
        self.assertEqual(publisher.calls, 1)
        status = pc.observe(self.control, self.views(), RESOURCE)
        by_id = {item["id"]: item for item in status["obligations"]}
        self.assertEqual(len(by_id), 2)
        arrived = [item for item in by_id.values() if item["arrived"]]
        self.assertEqual(len(arrived), 1)
        self.assertEqual(arrived[0]["state"], "pending")
        self.assertEqual(
            [part["evidence"] for part in arrived[0]["parts"]], [pc.NEVER_ATTEMPTED]
        )
        (uncertain,) = [item for item in by_id.values() if not item["arrived"]]
        self.assertEqual(uncertain["state"], "unresolved")
        self.assertEqual(
            [part["evidence"] for part in uncertain["parts"]], [pc.UNCERTAIN]
        )

        # B: only the named ambiguous group, proven by exact inspection.
        with closing(sqlite3.connect(publisher.path)) as db:
            raw = db.execute("SELECT request FROM publications").fetchone()[0]
        request = json.loads(raw)
        receipt = publisher.send(request)
        with patch.object(
            publisher, "inspect_publication", return_value=receipt, create=True
        ):
            result = pc.reconcile(
                self.control,
                self.views(),
                RESOURCE,
                "cutover-1",
                producer=pc.PRODUCER_NATIVE,
                group={
                    "operation_id": uncertain["id"],
                    "binding_sha256": uncertain["binding_sha256"],
                },
            )
        self.assertEqual([part["evidence"] for part in result["parts"]], [pc.PROVEN])
        self.assertEqual(self.controller.advance_one(queued)["state"], "queued")
        calls = publisher.calls
        # The queued group has no committed anchor: completion cannot apply
        # (a fresh commit would be a new publication), before or after its
        # original deadline. It stays queued and unsent.
        group = {
            "operation_id": arrived[0]["id"],
            "binding_sha256": arrived[0]["binding_sha256"],
        }
        for now in (self.now, arrived[0]["not_after_ms"]):
            self.now = now
            with patch.object(
                publisher, "prepare_publication_completion", create=True
            ) as prepare:
                result = pc.reconcile(
                    self.control,
                    self.views(),
                    RESOURCE,
                    "cutover-1",
                    producer=pc.PRODUCER_NATIVE,
                    group=group,
                )
            prepare.assert_not_called()
            self.assertEqual(result["reason"], "anchor_never_attempted")
            self.assertEqual(publisher.calls, calls)

        # A recomposed body whose producer for this resource is retired keeps
        # the pause and reports the obligation on its original route only.
        self.compose()
        self.assertFalse(self.control.admits(RESOURCE))
        status = pc.observe(self.control, self.views(), RESOURCE)
        (retired,) = status["obligations"]
        self.assertEqual(
            (retired["state"], retired["reason"]),
            ("unresolved", "original_route_unavailable"),
        )
        self.assertEqual(
            _producer(status["views"][0], pc.PRODUCER_NATIVE)[0]["state"], pc.CLOSED
        )
        result = pc.reconcile(
            self.control,
            self.views(),
            RESOURCE,
            "cutover-1",
            producer=pc.PRODUCER_NATIVE,
            group=group,
        )
        self.assertEqual(result["reason"], "original_route_unavailable")
        self.assertEqual((publisher.calls, self.transport.calls), (calls, []))

    def test_private_pair_without_default_transport_is_loaded_and_paused(
        self,
    ) -> None:
        from tests.visibility_fixtures import private_sibling_fixture

        pair = ("embodiment:local", "embodiment:claude")
        private, publisher = private_sibling_fixture(
            self.path.with_name("private.sqlite"), POLICY, pair
        )
        self.compose(transport=None, private_sibling_visibility=private)
        resource = {
            "surface_ref": "conversation:private-fixture",
            "audience": ["human:fixture"],
        }
        status = pc.observe(self.control, self.views(), resource)
        (native,) = _producer(status["views"][0], pc.PRODUCER_NATIVE)
        # release_enabled=false and a loaded private route coexist.
        self.assertFalse(native["release_enabled"])
        self.assertEqual(native["state"], pc.LOADED)
        self.assertEqual(native["routes"][0]["route"], "private-sibling")
        self.assertEqual(native["routes"][0]["embodiments"], sorted(pair))
        self.assertEqual(status["views"][0]["state"], pc.LOADED)

        pc.pause(self.control, self.views(), resource, "cutover-1", "operator:a")
        message = {
            "event_id": "private",
            "event_digest": "0" * 64,
            "sender": "dm:being:v1:alice/embodiment-a",
            "recipients": ["dm:being:v1:bob/embodiment-b"],
            "thread_id": "dm137-integration",
            "reply_to": None,
            "kind": "message",
            "content": {"text": "fixture private text"},
        }
        selected = self._admit(
            "private",
            path_id="peer-converse-request",
            sibling_embodiments=pair,
            projection=message,
        )
        self.assertEqual(self.controller.advance_one(selected)["state"], "queued")
        self.assertEqual(publisher.calls, 0)
        paused = pc.observe(self.control, self.views(), resource)
        self.assertEqual(paused["summary"]["pending"], 1)
        pc.resume(
            self.control,
            self.views(),
            resource,
            "cutover-1",
            paused["observation_sha256"],
        )
        self.assertEqual(self.controller.advance_one(selected)["state"], "confirmed")
        self.assertEqual(publisher.calls, 1)

    def test_closed_base_closed_view_with_echo_and_unknown(self) -> None:
        self.compose()
        root = self.root
        base = closed_visibility(clock=lambda: self.now)
        closed = pc.describe_view("base", _view(base, root=root), RESOURCE)
        self.assertEqual(closed["state"], pc.CLOSED)
        self.assertEqual(
            [item["state"] for item in closed["producers"]], [pc.CLOSED, pc.CLOSED]
        )
        self.assertEqual(_producer(closed, pc.PRODUCER_NATIVE)[0]["routes"], [])

        channel = SimpleNamespace(echo=_echo("/fixture/tribe.sock", FakeJournal()))
        with patch.object(pc, "_mailbox_channels", return_value=[channel]):
            v4 = pc.describe_view("application:x", _view(base, root=root), RESOURCE)
            self.assertEqual(v4["state"], pc.LOADED)
            (echo,) = _producer(v4, pc.PRODUCER_ECHO)
            self.assertEqual(echo["route"]["socket_path"], "/fixture/tribe.sock")
            self.assertEqual(_producer(v4, pc.PRODUCER_NATIVE)[0]["state"], pc.CLOSED)
            other = pc.describe_view(
                "application:x",
                _view(base, root=root),
                {"surface_ref": SURFACE, "audience": ["human:other"]},
            )
            self.assertEqual(other["state"], pc.CLOSED)

        # Unknown: a producer whose route cannot be classified.
        unknown = pc.describe_view("base", _view(object(), root=root), RESOURCE)
        self.assertEqual(unknown["state"], pc.UNKNOWN)
        opaque = SimpleNamespace(echo=lambda record: None)
        with patch.object(pc, "_mailbox_channels", return_value=[opaque]):
            self.assertEqual(
                pc.describe_view("base", _view(base, root=root), RESOURCE)["state"],
                pc.UNKNOWN,
            )


class SwitchRecoveryTests(GroupMailboxMaintenanceTests):
    """Acceptance test 1 on real signed v4 generations and Cluster's view path."""

    def echo(self, name: str) -> dict[str, Any]:
        return {
            "socket": str(Path(self.scratch.name) / name / "control.sock"),
            "surface_ref": SURFACE,
            "audience": AUDIENCE,
        }

    def switch(self, echo: dict[str, Any], expected: str) -> str:
        from daimon_matrix.messaging_config import read_publication
        from daimon_matrix.operator_messaging import configure_group_mailbox

        current, _ = read_publication(self.runtime, self.app)
        return configure_group_mailbox(
            self.fresh(),
            self.app,
            dict(current["mailbox"], echo=echo),
            expected_application_sha256=expected,
        )["application_sha256"]

    def serve(self, pin: str) -> Any:
        from daimon_matrix.chat_host import application_view
        from daimon_matrix.operator_messaging import _close_mailbox

        view = application_view(
            self.fresh(),
            self.app,
            self.installation,
            expected_application_sha256=pin,
        )
        self.addCleanup(_close_mailbox, view)
        return view

    def status(self, view: Any) -> dict[str, Any]:
        control = pc.control_for(view.state_root)
        return pc.observe(control, [(pc.view_key(view), view)], RESOURCE)

    def test_interrupted_switch_never_serves_a_stale_selection(self) -> None:
        from daimon_matrix.messaging_config import (
            MessagingConfigError,
            read_publication,
        )
        from daimon_matrix.operator_messaging import rebuild_tribe_application

        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        try:
            self.configure(dict(self.mailbox(), echo=self.echo("old")))
        except ValueError as error:
            self.skipTest(f"fixture runtime cannot compose a mailbox: {error}")
        published, _ = read_publication(self.runtime, self.app)
        membership = self.membership(published["tribe"]["policy"]["tribe_ref"])
        old = rebuild_tribe_application(
            self.fresh(),
            self.app,
            membership,
            expected_application_sha256=pc._digest(published),
        )["application_sha256"]
        visibility = Path(tempfile.mkdtemp(dir=self.app.parent))
        visibility.chmod(0o700)
        self.installation = visibility / "installation.json"
        self.installation.write_bytes(b'{"retired": "group visibility installation"}')
        self.installation.chmod(0o600)
        retired = self.installation.read_bytes()

        running = self.serve(old)
        control = pc.control_for(running.state_root)
        self.addCleanup(lambda: control._release(RESOURCE, "switch-1"))
        channel = running.service.messaging.channels["tribe"]
        journal = FakeJournal()
        channel.echo.transport = journal
        pc.pause(
            control, [(pc.view_key(running), running)], RESOURCE, "switch-1", "op:a"
        )
        # A send that arrives during the switch is kept on its original route.
        send_id = str(uuid.uuid4())
        channel._publish_echo(send_id, {"scope": "tribe", "text": "eco"})
        time.sleep(0.2)
        self.assertEqual(journal.sends, [])

        # Forward write 1; the maintenance process is lost before re-selection.
        new = self.switch(self.echo("new"), old)
        self.assertNotEqual(new, old)
        # The running body still reports what it actually loaded.
        stale = self.status(running)
        (echo,) = _producer(stale["views"][0], pc.PRODUCER_ECHO)
        self.assertEqual(echo["route"]["socket_path"], self.echo("old")["socket"])
        # Ordinary startup with the stale selection refuses to serve.
        with self.assertRaisesRegex(
            MessagingConfigError, "messaging_application_selection_mismatch"
        ):
            self.serve(old)
        # Offline recovery: the same write recovers, then the selection moves.
        self.assertEqual(self.switch(self.echo("new"), old), new)
        served = self.serve(new)
        status = self.status(served)
        self.assertEqual(status["pause"]["cutover_id"], "switch-1")
        view = status["views"][0]
        self.assertEqual(view["loaded_application_sha256"], new)
        (echo,) = _producer(view, pc.PRODUCER_ECHO)
        (native,) = _producer(view, pc.PRODUCER_NATIVE)
        self.assertEqual(
            (echo["state"], echo["route"]["socket_path"]),
            (pc.LOADED, self.echo("new")["socket"]),
        )
        self.assertEqual(
            (native["state"], native["release_enabled"]), (pc.CLOSED, False)
        )
        (item,) = [i for i in status["obligations"] if i["id"] == send_id]
        self.assertEqual(
            (item["state"], item["reason"]), ("unresolved", "destination_changed")
        )
        self.assertEqual(
            item["original_destination"]["socket_path"], self.echo("old")["socket"]
        )
        self.assertEqual(self.installation.read_bytes(), retired)

        # Reverse: write 1, lost, the stale selection refuses, then recovery.
        self.assertEqual(self.switch(self.echo("old"), new), old)
        with self.assertRaisesRegex(
            MessagingConfigError, "messaging_application_selection_mismatch"
        ):
            self.serve(new)
        self.assertEqual(self.switch(self.echo("old"), new), old)
        back = self.status(self.serve(old))
        (echo,) = _producer(back["views"][0], pc.PRODUCER_ECHO)
        self.assertEqual(echo["route"]["socket_path"], self.echo("old")["socket"])
        self.assertEqual(back["pause"]["cutover_id"], "switch-1")
        (item,) = [i for i in back["obligations"] if i["id"] == send_id]
        self.assertEqual(item["state"], "pending")
        self.assertEqual(self.installation.read_bytes(), retired)
        for path in (self.app / "archive-group-v3").rglob("*"):
            if path.is_dir():
                path.chmod(0o700)
        (self.app / "archive-group-v3").chmod(0o700)


class PublicationServiceTests(RootLedgerFixture):
    """The four methods need exactly the host publication-controller grant."""

    def test_methods_are_served_only_to_the_publication_controller(self) -> None:
        from daimon_matrix.local_api import (
            LocalApiError,
            create_capability,
            create_request,
        )
        from daimon_matrix.service import PUBLICATION_CONTROL_METHODS, HostedWeave
        from tests.test_dm022_ledger import NOW

        state = self.root_path / "publication-state"
        state.mkdir(mode=0o700)
        controller = create_capability(
            b"p" * 32,
            client_id="client:host:service-a:publication-controller",
            methods=sorted(PUBLICATION_CONTROL_METHODS),
            not_before_ms=NOW - 10_000,
            not_after_ms=NOW + 10_000,
        )
        impostor = create_capability(
            b"q" * 32,
            client_id="client:host:service-a:receiving-controller",
            methods=sorted(PUBLICATION_CONTROL_METHODS),
            not_before_ms=NOW - 10_000,
            not_after_ms=NOW + 10_000,
        )
        service = HostedWeave(
            self.ledger_a,
            self.signers["legion"],
            {item.capability_id: item for item in (controller, impostor)},
            lambda: NOW,
            "dm:runtime:v1:" + "a" * 43,
            "service-a",
            publication_root=state,
        )
        view = _view(closed_visibility(clock=lambda: NOW), root=state)
        pc.register_served(view)
        self.addCleanup(pc.unregister_served, view)
        self.addCleanup(lambda: pc.control_for(state)._release(RESOURCE, "cutover-1"))

        def call(capability: Any, index: int, method: str, params: Any) -> Any:
            return service.handle(
                create_request(
                    capability,
                    request_id=f"30000000-0000-4000-8000-{index:012d}",
                    issued_at_ms=NOW,
                    method=method,
                    params=params,
                    nonce=index.to_bytes(16, "big"),
                )
            )

        with self.assertRaisesRegex(LocalApiError, "authentication_failed"):
            call(impostor, 1, "publication.status", {"resource": RESOURCE})
        status = call(controller, 2, "publication.status", {"resource": RESOURCE})
        self.assertEqual(status["result"]["schema"], pc.STATUS_SCHEMA)
        self.assertEqual(status["result"]["views"][0]["state"], pc.CLOSED)
        paused = call(
            controller,
            3,
            "publication.pause",
            {"resource": RESOURCE, "cutover_id": "cutover-1"},
        )["result"]
        self.assertEqual(
            paused["pause"]["operator"],
            "client:host:service-a:publication-controller",
        )
        refused = call(
            controller,
            4,
            "publication.resume",
            {
                "resource": RESOURCE,
                "cutover_id": "cutover-1",
                "expected_observation_sha256": "0" * 64,
            },
        )
        self.assertEqual(refused["error"]["code"], "publication_resume_stale")
        resumed = call(
            controller,
            5,
            "publication.resume",
            {
                "resource": RESOURCE,
                "cutover_id": "cutover-1",
                "expected_observation_sha256": paused["observation_sha256"],
            },
        )["result"]
        self.assertTrue(resumed["changed"])


def load_tests(
    loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None
) -> unittest.TestSuite:
    """Only this module's cases; the fixtures borrowed above run in their own."""
    suite = unittest.TestSuite()
    for case in (
        EchoPublicationTests,
        NativePublicationTests,
        SwitchRecoveryTests,
        PublicationServiceTests,
    ):
        suite.addTests(
            case(name) for name in loader.getTestCaseNames(case) if name in vars(case)
        )
    return suite


if __name__ == "__main__":
    unittest.main()
