#!/usr/bin/env python3
"""#585 mailbox and outbox: no false delivery, no lost acknowledged mail."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from typing import Any, ClassVar
from unittest.mock import patch

from daimon_core.canonical import b64url
from daimon_core.identity import ed25519_public, generate_ed25519_seed
from daimon_matrix.mailbox import (
    DEFAULT_LIMITS,
    INTAKE_PATH,
    IntakeServer,
    LaneDirectory,
    Limits,
    Mailbox,
    MailboxChannel,
    MailboxError,
    Outbox,
    bind_address,
    compose_mailbox,
    http_transport,
    journal_echo,
    seal,
    seed_signer,
    text_payload,
    verify_binding,
)

ALICE = "dm:being:v1:" + b64url(b"a" * 32)
BOB = "dm:being:v1:" + b64url(b"b" * 32)
ALICE_BODY = {"being_ref": ALICE, "embodiment_id": "embodiment:alice-claude"}


class Directory:
    def __init__(self) -> None:
        self.author_seed = generate_ed25519_seed()
        self.mailbox_seed = generate_ed25519_seed()
        self.members = {ALICE, BOB}
        self.addresses = {"alice@host-a": ALICE, "bob@host-b": BOB}

    def address_being(self, address: str) -> str | None:
        return self.addresses.get(address)

    def mailbox_key(self, address: str) -> bytes | None:
        return ed25519_public(self.mailbox_seed) if address == "bob@host-b" else None

    def author_key(self, being_ref: str, embodiment_id: str) -> bytes | None:
        if (being_ref, embodiment_id) == (ALICE, ALICE_BODY["embodiment_id"]):
            return ed25519_public(self.author_seed)
        return None

    def is_member(self, being_ref: str) -> bool:
        return being_ref in self.members


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class MailboxTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.directory = Directory()
        self.clock = Clock()
        self.mailbox = self.open_mailbox()
        self.calls: list[str] = []
        self.network = "up"
        self.outbox = self.open_outbox()

    def tearDown(self) -> None:
        self.mailbox.close()
        self.outbox.close()
        self.tmp.cleanup()

    def open_mailbox(self, limits: Limits = DEFAULT_LIMITS) -> Mailbox:
        return Mailbox(
            self.root / "bob.sqlite",
            address="bob@host-b",
            signer=seed_signer(self.directory.mailbox_seed),
            directory=self.directory,
            limits=limits,
        )

    def open_outbox(self) -> Outbox:
        return Outbox(
            self.root / "alice-outbox.sqlite",
            sender="alice@host-a",
            directory=self.directory,
            transport=self.transport,
            clock=self.clock,
        )

    def transport(self, recipient: str, wire: Any, payload: bytes) -> Any:
        self.calls.append(recipient)
        if self.network == "partition":
            raise ConnectionError("unreachable")
        receipt = self.mailbox.intake(wire, payload)
        if self.network == "lose_ack":
            raise TimeoutError("response lost")
        return receipt

    def wire(self, payload: bytes = b"hola", **kwargs: Any) -> dict[str, Any]:
        return seal(
            signer=seed_signer(self.directory.author_seed),
            sender="alice@host-a",
            recipient="bob@host-b",
            author=ALICE_BODY,
            payload=payload,
            **kwargs,
        )

    def stored(self) -> int:
        return len(self.mailbox.messages())

    def test_send_is_committed_then_delivered_with_a_verified_signed_receipt(
        self,
    ) -> None:
        wire = self.wire()
        self.assertEqual(self.outbox.send(wire, b"hola")["state"], "enviado")
        [result] = self.outbox.deliver_due()
        self.assertEqual(result["state"], "entregado")
        status = self.outbox.status(wire["envelope"]["message_id"])
        self.assertEqual(status["state"], "entregado")
        self.assertEqual(status["receipt"]["receipt"]["mailbox_seq"], 1)
        [mail] = self.mailbox.messages()
        self.assertEqual(mail["payload"], b"hola")
        self.assertEqual(mail["envelope"]["author"]["being_ref"], ALICE)
        self.assertEqual(self.outbox.deliver_due(), [])

    def test_lost_ack_retries_the_identical_envelope_and_gets_the_same_receipt(
        self,
    ) -> None:
        wire = self.wire()
        self.outbox.send(wire, b"hola")
        self.network = "lose_ack"
        [first] = self.outbox.deliver_due()
        self.assertTrue(first["retrying"])
        self.assertEqual(self.stored(), 1)
        self.network = "up"
        self.assertEqual(self.outbox.deliver_due(), [])  # backing off
        self.clock.now += 3
        [second] = self.outbox.deliver_due()
        self.assertEqual(second["state"], "entregado")
        self.assertEqual(second["receipt"]["receipt"]["mailbox_seq"], 1)
        self.assertEqual(self.stored(), 1)

    def test_partition_keeps_the_message_and_backs_off_without_dropping_it(
        self,
    ) -> None:
        wire = self.wire()
        self.outbox.send(wire, b"hola")
        self.network = "partition"
        for _ in range(5):
            self.outbox.deliver_due()
            self.clock.now += 4000
        status = self.outbox.status(wire["envelope"]["message_id"])
        self.assertEqual(
            (status["state"], status["attempts"], status["last_error"]),
            ("enviado", 5, "ConnectionError"),
        )
        self.network = "up"
        self.outbox.deliver_due()
        self.assertEqual(
            self.outbox.status(wire["envelope"]["message_id"])["state"], "entregado"
        )

    def test_sender_restart_after_commit_still_delivers(self) -> None:
        wire = self.wire()
        self.outbox.send(wire, b"hola")
        self.outbox.close()
        self.outbox = self.open_outbox()  # process crashed after the outbox commit
        [result] = self.outbox.deliver_due()
        self.assertEqual(result["state"], "entregado")

    def test_duplicate_send_and_intake_are_idempotent(self) -> None:
        wire = self.wire()
        self.assertEqual(
            self.outbox.send(wire, b"hola"), self.outbox.send(wire, b"hola")
        )
        first = self.mailbox.intake(wire, b"hola")
        self.assertEqual(self.mailbox.intake(wire, b"hola"), first)
        self.assertEqual(self.stored(), 1)

    def test_same_id_with_different_content_is_refused_everywhere(self) -> None:
        wire = self.wire()
        other = self.wire(b"otra", message_id=wire["envelope"]["message_id"])
        self.outbox.send(wire, b"hola")
        self.mailbox.intake(wire, b"hola")
        for operation in (
            lambda: self.outbox.send(other, b"otra"),
            lambda: self.mailbox.intake(other, b"otra"),
        ):
            with self.assertRaises(MailboxError) as refused:
                operation()
            self.assertEqual(refused.exception.code, "conflicting_message")
        self.assertEqual(self.mailbox.messages()[0]["payload"], b"hola")

    def test_intake_verifies_author_membership_address_and_payload(self) -> None:
        wire = self.wire()
        cases = {
            "bad_signature": (dict(wire, signature=b64url(b"x" * 64)), b"hola"),
            "payload_mismatch": (wire, b"HOLA"),
        }
        for code, (candidate, payload) in cases.items():
            with self.assertRaises(MailboxError) as refused:
                self.mailbox.intake(candidate, payload)
            self.assertEqual(refused.exception.code, code)
        self.directory.members.discard(ALICE)
        with self.assertRaises(MailboxError) as refused:
            self.mailbox.intake(wire, b"hola")
        self.assertEqual(refused.exception.code, "sender_not_member")
        self.directory.members.add(ALICE)
        self.directory.addresses["alice@host-a"] = BOB
        with self.assertRaises(MailboxError) as refused:
            self.mailbox.intake(wire, b"hola")
        self.assertEqual(refused.exception.code, "unknown_sender_address")
        misaddressed = seal(
            signer=seed_signer(self.directory.author_seed),
            sender="alice@host-a",
            recipient="carol@host-a",
            author=ALICE_BODY,
            payload=b"hola",
        )
        with self.assertRaises(MailboxError) as refused:
            self.mailbox.intake(misaddressed, b"hola")
        self.assertEqual(refused.exception.code, "wrong_mailbox")
        self.assertEqual(self.stored(), 0)

    def test_full_disk_during_intake_stores_nothing_and_issues_no_receipt(self) -> None:
        wire = self.wire(b"x" * 200_000)
        self.outbox.send(wire, b"x" * 200_000)
        db: sqlite3.Connection = self.mailbox._store.db
        (pages,) = db.execute("PRAGMA page_count").fetchone()
        db.execute(f"PRAGMA max_page_count={pages + 2}")
        [failed] = self.outbox.deliver_due()
        self.assertTrue(failed["retrying"])
        self.assertEqual(
            self.outbox.status(wire["envelope"]["message_id"])["state"], "enviado"
        )
        self.assertEqual(self.stored(), 0)
        db.execute("PRAGMA max_page_count=1073741823")
        self.clock.now += 3
        [delivered] = self.outbox.deliver_due()
        self.assertEqual(delivered["state"], "entregado")
        self.assertEqual(self.stored(), 1)

    def test_capacity_is_refused_visibly_before_exhaustion(self) -> None:
        self.mailbox.close()
        self.mailbox = self.open_mailbox(
            Limits(
                payload_bytes=10,
                mailbox_bytes=12,
                mailbox_messages=5,
                sender_share_percent=100,
            )
        )
        self.mailbox.intake(self.wire(b"abcdefgh"), b"abcdefgh")
        with self.assertRaises(MailboxError) as refused:
            self.mailbox.intake(self.wire(b"ijklmn"), b"ijklmn")
        self.assertEqual(refused.exception.code, "mailbox_full")
        with self.assertRaises(MailboxError) as refused:
            self.mailbox.intake(self.wire(b"x" * 11), b"x" * 11)
        self.assertEqual(refused.exception.code, "payload_too_large")
        self.assertEqual(self.stored(), 1)

    def test_sequence_continues_the_replaced_inbox(self) -> None:
        self.mailbox.close()
        self.mailbox = Mailbox(
            self.root / "floor.sqlite",
            address="bob@host-b",
            signer=seed_signer(self.directory.mailbox_seed),
            directory=self.directory,
            sequence_floor=19051,
        )
        receipt = self.mailbox.intake(*[self.wire(), b"hola"])
        self.assertEqual(receipt["receipt"]["mailbox_seq"], 19052)
        self.assertEqual(self.mailbox.messages(after=19051)[0]["seq"], 19052)
        self.assertEqual(self.mailbox.legacy_after(), 19051)
        old = {"event_id": str(uuid.uuid4()), "being_ref": ALICE}
        self.assertFalse(self.mailbox.import_legacy(old, 19000))  # read before cutover
        self.assertTrue(
            self.mailbox.import_legacy(dict(old, event_id=str(uuid.uuid4())), 19060)
        )

    def test_taken_is_recorded_and_untaken_mail_is_visible(self) -> None:
        self.mailbox.intake(self.wire(), b"hola")
        self.assertEqual(self.mailbox.untaken(older_than_ms=-1), 1)
        [mail] = self.mailbox.messages()
        self.assertEqual(self.mailbox.mark_taken([mail["seq"]]), 1)
        self.assertEqual(self.mailbox.mark_taken([mail["seq"]]), 0)
        self.assertEqual(self.mailbox.untaken(older_than_ms=-1), 0)
        self.assertEqual(self.mailbox.prune_taken(retention_ms=-1), 1)
        self.assertIsNone(self.mailbox.messages()[0]["payload"])

    def test_pruned_payload_frees_space_and_still_deduplicates(self) -> None:
        self.mailbox.close()
        self.mailbox = self.open_mailbox(
            Limits(
                payload_bytes=10,
                mailbox_bytes=10,
                mailbox_messages=5,
                sender_share_percent=100,
            )
        )
        first = self.wire(b"abcdefgh")
        receipt = self.mailbox.intake(first, b"abcdefgh")
        self.assertTrue(
            self.mailbox.prune_payload(ALICE, first["envelope"]["message_id"])
        )
        self.assertEqual(self.mailbox.intake(first, b"abcdefgh"), receipt)
        self.mailbox.intake(self.wire(b"ijklmnop"), b"ijklmnop")
        self.assertEqual(
            [m["payload"] for m in self.mailbox.messages()], [None, b"ijklmnop"]
        )

    def test_a_receipt_not_signed_by_the_recipient_mailbox_is_not_delivery(
        self,
    ) -> None:
        wire = self.wire()
        self.outbox.send(wire, b"hola")
        self.directory.mailbox_seed, real = (
            generate_ed25519_seed(),
            self.directory.mailbox_seed,
        )
        self.mailbox._signer = seed_signer(real)
        [result] = self.outbox.deliver_due()
        self.assertEqual(result["error"], "receipt_unverified")
        self.assertEqual(
            self.outbox.status(wire["envelope"]["message_id"])["state"], "enviado"
        )

    def test_address_binding_is_the_beings_signed_statement(self) -> None:
        being_seed = generate_ed25519_seed()
        key = ed25519_public(self.directory.mailbox_seed)
        binding = bind_address(
            signer=seed_signer(being_seed),
            address="bob@host-b",
            being_ref=BOB,
            mailbox_key=key,
        )
        self.assertEqual(
            verify_binding(binding, being_key=ed25519_public(being_seed)),
            {"address": "bob@host-b", "being_ref": BOB, "mailbox_key": key},
        )
        forged = {
            "binding": dict(binding["binding"], address="bob@host-a"),
            "signature": binding["signature"],
        }
        for candidate, signer in (
            (forged, being_seed),
            (binding, generate_ed25519_seed()),
        ):
            with self.assertRaises(MailboxError):
                verify_binding(candidate, being_key=ed25519_public(signer))


class LifecycleTests(MailboxTests):
    """M3: fairness, revocation, rotation, attachments."""

    def test_one_sender_cannot_fill_the_mailbox(self) -> None:
        self.mailbox.close()
        self.mailbox = self.open_mailbox(
            Limits(mailbox_messages=8, sender_share_percent=25)
        )
        for _ in range(2):
            self.mailbox.intake(*self.pair())
        with self.assertRaises(MailboxError) as refused:
            self.mailbox.intake(*self.pair())
        self.assertEqual(refused.exception.code, "sender_backlog_full")
        self.assertEqual(self.stored(), 2)

    def pair(self, payload: bytes = b"hola") -> tuple[dict[str, Any], bytes]:
        return self.wire(payload), payload

    def test_revocation_keeps_history_and_refuses_new_mail(self) -> None:
        self.mailbox.intake(*self.pair())
        self.directory.members.discard(ALICE)
        with self.assertRaises(MailboxError) as refused:
            self.mailbox.intake(*self.pair(b"otra"))
        self.assertEqual(refused.exception.code, "sender_not_member")
        self.assertEqual([m["payload"] for m in self.mailbox.messages()], [b"hola"])

    def test_rotation_keeps_stored_mail_and_moves_to_the_new_key(self) -> None:
        self.mailbox.intake(*self.pair())
        old = self.directory.author_seed
        self.directory.author_seed = generate_ed25519_seed()
        stale = seal(
            signer=seed_signer(old),
            sender="alice@host-a",
            recipient="bob@host-b",
            author=ALICE_BODY,
            payload=b"vieja",
        )
        with self.assertRaises(MailboxError) as refused:
            self.mailbox.intake(stale, b"vieja")
        self.assertEqual(refused.exception.code, "bad_signature")
        self.mailbox.intake(*self.pair(b"nueva"))
        self.assertEqual(
            [m["payload"] for m in self.mailbox.messages()], [b"hola", b"nueva"]
        )

    def test_attachments_travel_by_reference(self) -> None:
        ref = {
            "name": "plan.pdf",
            "sha256": "a" * 64,
            "bytes": 1024,
            "url": "https://example.org/plan.pdf",
        }
        payload = text_payload("ver adjunto", attachments=[ref])
        self.assertIn(b"plan.pdf", payload)
        for bad in (
            {**ref, "sha256": "x"},
            {**ref, "url": "file:///etc"},
            {"name": "x"},
        ):
            with self.assertRaises(MailboxError):
                text_payload("x", attachments=[bad])


class JournalEchoTests(unittest.TestCase):
    def test_echo_commits_and_confirms_each_part_on_the_owner_socket(self) -> None:
        import os
        import socket

        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            path = Path(directory) / "c.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(path))
            os.chmod(path, 0o600)
            server.listen(8)
            commands: list[str] = []

            def serve() -> None:
                while True:
                    try:
                        connection, _ = server.accept()
                    except OSError:
                        return
                    with connection:
                        raw = b""
                        while not raw.endswith(b"\n"):
                            raw += connection.recv(65536)
                        command = json.loads(raw)["command"]
                        commands.append(command)
                        if command.startswith("matrix publication confirm"):
                            identifier = command.split()[3]
                            result = {
                                "publication_id": identifier,
                                "publication_acknowledged": True,
                            }
                        else:
                            result = {"accepted": True}
                        connection.sendall(
                            json.dumps({"ok": True, "result": result}).encode() + b"\n"
                        )

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                echo = journal_echo(
                    socket_path=str(path),
                    surface_ref="https://example.org/interaction/",
                    audience={"kind": "human", "ref": "human:fixture"},
                )
                echo(
                    {
                        "send_id": str(uuid.uuid4()),
                        "scope": "tribe",
                        "text": "hola tribu",
                    }
                )
                for to in ({"to": "Bob"}, {}):
                    echo(
                        {
                            "send_id": str(uuid.uuid4()),
                            "scope": "direct",
                            "text": "hola",
                            **to,
                        }
                    )
            finally:
                server.close()
            self.assertEqual(len(commands), 6)
            self.assertEqual(
                [
                    json.loads(c.removeprefix("matrix publication commit "))["text"]
                    for c in (commands[2], commands[4])
                ],
                ["Mensaje directo a Bob\n\nhola", "Mensaje directo\n\nhola"],
            )
            self.assertTrue(commands[0].startswith("matrix publication commit "))
            published = json.loads(
                commands[0].removeprefix("matrix publication commit ")
            )
            self.assertEqual(published["text"], "Mensaje a la tribu\n\nhola tribu")
            expected_id = uuid.uuid5(
                uuid.NAMESPACE_URL,
                "dm:visibility:{}:{}:{}".format(
                    published["binding_sha256"],
                    published["not_after_ms"],
                    published["part_index"],
                ),
            )
            self.assertEqual(published["publication_id"], str(expected_id))
            self.assertTrue(commands[1].startswith("matrix publication confirm "))


class RelayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.directory = Directory()
        self.mailbox = Mailbox(
            root / "bob.sqlite",
            address="bob@host-b",
            signer=seed_signer(self.directory.mailbox_seed),
            directory=self.directory,
            limits=Limits(
                payload_bytes=64,
                mailbox_bytes=64,
                mailbox_messages=8,
                sender_share_percent=100,
            ),
        )
        self.server = IntakeServer(("127.0.0.1", 0), {"bob@host-b": self.mailbox})
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        port = self.server.server_address[1]
        routes = {"bob@host-b": f"http://127.0.0.1:{port}{INTAKE_PATH}"}
        self.clock = Clock()
        self.outbox = Outbox(
            root / "alice-outbox.sqlite",
            sender="alice@host-a",
            directory=self.directory,
            transport=http_transport(routes.get, timeout=5),
            clock=self.clock,
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
        self.mailbox.close()
        self.outbox.close()
        self.tmp.cleanup()

    def wire(self, payload: bytes, **kwargs: Any) -> dict[str, Any]:
        return seal(
            signer=seed_signer(self.directory.author_seed),
            sender="alice@host-a",
            recipient="bob@host-b",
            author=ALICE_BODY,
            payload=payload,
            **kwargs,
        )

    def test_http_relay_delivers_once_with_the_mailbox_receipt(self) -> None:
        wire = self.wire(b"hola")
        self.outbox.send(wire, b"hola")
        [result] = self.outbox.deliver_due()
        self.assertEqual(result["state"], "entregado")
        self.assertEqual(len(self.mailbox.messages()), 1)

    def test_a_terminal_refusal_stops_retrying_and_a_full_mailbox_retries(self) -> None:
        first = self.wire(b"a" * 60)
        self.outbox.send(first, b"a" * 60)
        self.outbox.deliver_due()
        full = self.wire(b"b" * 10)
        self.outbox.send(full, b"b" * 10)
        [retry] = self.outbox.deliver_due()
        self.assertEqual((retry["state"], retry["error"]), ("enviado", "mailbox_full"))
        self.assertTrue(retry["retrying"])
        conflict = self.wire(b"c", message_id=first["envelope"]["message_id"])
        # A different sender outbox cannot reuse an id the mailbox already holds.
        other = Outbox(
            Path(self.tmp.name) / "other.sqlite",
            sender="alice@host-a",
            directory=self.directory,
            transport=self.outbox.transport,
            clock=self.clock,
        )
        try:
            other.send(conflict, b"c")
            [failed] = other.deliver_due()
        finally:
            other.close()
        self.assertEqual(
            (failed["state"], failed["error"]), ("fallo", "conflicting_message")
        )
        self.assertFalse(failed["retrying"])


class FakeAuthority:
    def __init__(
        self, bodies: dict[str, bytes], inactive: tuple[str, ...] = ()
    ) -> None:
        self.manifest = type("M", (), {})()
        self.manifest.value = {
            "embodiments": [
                {
                    "embodiment_id": body,
                    "embodiment_credential_id": "cred:" + body,
                    "status": "retired" if body in inactive else "active",
                }
                for body in bodies
            ]
        }
        self.credentials = {
            "cred:" + body: {
                "body": {"signing_key": {"public": b64url(ed25519_public(seed))}}
            }
            for body, seed in bodies.items()
        }


class FakeLane:
    def __init__(self) -> None:
        self.seeds = {
            "bob-claude": generate_ed25519_seed(),
            "bob-codex": generate_ed25519_seed(),
        }
        self.inactive: tuple[str, ...] = ()
        self.members = [{"principal_id": BOB, "state": "active"}]

    def _active(self, being_ref: str) -> FakeAuthority:
        if being_ref != BOB:
            raise ValueError("unknown")
        return FakeAuthority(self.seeds, self.inactive)

    def snapshot(self, tribe_ref: str, at_ms: int) -> Any:
        snapshot = type("S", (), {})()
        snapshot.value = {"members": self.members}
        return snapshot


class LaneDirectoryTests(unittest.TestCase):
    def test_binding_counts_only_when_an_active_body_of_the_being_serves_it(
        self,
    ) -> None:
        lane = FakeLane()
        claude = lane.seeds["bob-claude"]
        good = bind_address(
            signer=seed_signer(claude),
            address="bob@host-b",
            being_ref=BOB,
            mailbox_key=ed25519_public(claude),
        )
        stranger = generate_ed25519_seed()
        foreign_key = bind_address(
            signer=seed_signer(claude),
            address="bob@host-c",
            being_ref=BOB,
            mailbox_key=ed25519_public(stranger),
        )
        forged = bind_address(
            signer=seed_signer(stranger),
            address="bob@host-d",
            being_ref=BOB,
            mailbox_key=ed25519_public(stranger),
        )
        directory = LaneDirectory(
            lane=lane,
            tribe_ref="tribe",
            bindings=[good, foreign_key, forged],
            clock=lambda: 1,
        )
        self.assertEqual(directory.address_being("bob@host-b"), BOB)
        self.assertEqual(directory.mailbox_key("bob@host-b"), ed25519_public(claude))
        self.assertIsNone(directory.address_being("bob@host-c"))
        self.assertIsNone(directory.address_being("bob@host-d"))
        self.assertEqual(
            directory.author_key(BOB, "bob-codex"),
            ed25519_public(lane.seeds["bob-codex"]),
        )
        self.assertTrue(directory.is_member(BOB))
        self.assertFalse(directory.is_member(ALICE))
        lane.inactive = ("bob-claude",)
        self.assertIsNone(directory.mailbox_key("bob@host-b"))
        self.assertIsNone(directory.author_key(BOB, "bob-claude"))
        lane.members = [{"principal_id": BOB, "state": "revoked"}]
        self.assertFalse(directory.is_member(BOB))

    def test_peers_read_each_others_published_bindings(self) -> None:
        lane = FakeLane()
        claude = lane.seeds["bob-claude"]
        published = bind_address(
            signer=seed_signer(claude),
            address="bob@host-b",
            being_ref=BOB,
            mailbox_key=ed25519_public(claude),
        )
        server = IntakeServer(("127.0.0.1", 0), {}, bindings=[published])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            directory = LaneDirectory(
                lane=lane, tribe_ref="tribe", bindings=[], clock=lambda: 1
            )
            self.assertIsNone(directory.address_being("bob@host-b"))
            url = f"http://127.0.0.1:{server.server_address[1]}{INTAKE_PATH}"
            self.assertEqual(directory.fetch(url), 1)
            self.assertEqual(directory.address_being("bob@host-b"), BOB)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)


class ChannelTests(unittest.TestCase):
    """Two hosts, one mailbox each; rows keep the shape existing readers use."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.alice_seed = generate_ed25519_seed()
        self.bob_seed = generate_ed25519_seed()
        bodies = {
            (ALICE, "alice-claude"): self.alice_seed,
            (BOB, "bob-codex"): self.bob_seed,
        }
        test = self

        class Both:
            def address_being(self, address: str) -> str | None:
                return {"alice@host-a": ALICE, "bob@host-b": BOB}.get(address)

            def mailbox_key(self, address: str) -> bytes | None:
                seed = {
                    "alice@host-a": test.alice_seed,
                    "bob@host-b": test.bob_seed,
                }.get(address)
                return None if seed is None else ed25519_public(seed)

            def author_key(self, being_ref: str, embodiment_id: str) -> bytes | None:
                seed = bodies.get((being_ref, embodiment_id))
                return None if seed is None else ed25519_public(seed)

            def is_member(self, being_ref: str) -> bool:
                return being_ref in {ALICE, BOB}

        directory = Both()
        self.mailboxes: dict[str, Mailbox] = {}
        self.channels: dict[str, MailboxChannel] = {}

        def transport(recipient: str, wire: Any, payload: bytes) -> Any:
            return self.mailboxes[recipient].intake(wire, payload)

        for address, being, body, seed in (
            ("alice@host-a", ALICE, "alice-claude", self.alice_seed),
            ("bob@host-b", BOB, "bob-codex", self.bob_seed),
        ):
            mailbox = Mailbox(
                root / f"{address}.sqlite",
                address=address,
                signer=seed_signer(seed),
                directory=directory,
            )
            outbox = Outbox(
                root / f"{address}-out.sqlite",
                sender=address,
                directory=directory,
                transport=transport,
            )
            self.mailboxes[address] = mailbox
            self.channels[address] = MailboxChannel(
                mailbox=mailbox,
                outbox=outbox,
                author={"being_ref": being, "embodiment_id": body},
                signer=seed_signer(seed),
                recipients=lambda destination: ["alice@host-a", "bob@host-b"],
                policy={"channel": "tribe"},
            )

    def tearDown(self) -> None:
        for channel in self.channels.values():
            channel.mailbox.close()
            channel.outbox.close()
        self.tmp.cleanup()

    def test_send_page_reply_and_inspect(self) -> None:
        send_id, thread_id = str(uuid.uuid4()), str(uuid.uuid4())
        alice, bob = self.channels["alice@host-a"], self.channels["bob@host-b"]
        sent = alice.send(
            client_id="c", send_id=send_id, thread_id=thread_id, text="hola bob"
        )
        self.assertEqual(sent["state"], "entregado")
        self.assertEqual(
            [leg["recipient"] for leg in sent["recipients"]], ["bob@host-b"]
        )
        [row] = bob.page(after=0, limit=10)
        message = row["message"]
        self.assertEqual(row["inbox_sequence"], 1)
        self.assertEqual(message["being_ref"], ALICE)
        self.assertEqual(message["origin"]["embodiment_id"], "alice-claude")
        self.assertEqual(message["payload"]["intent"]["thread_id"], thread_id)
        self.assertEqual(message["payload"]["body"]["text"], "hola bob")
        self.assertRegex(message["content_hash"], "^[0-9a-f]{64}$")
        self.assertEqual(bob.message(message["event_id"]), message)
        reply = bob.send(
            client_id="c",
            send_id=str(uuid.uuid4()),
            thread_id=thread_id,
            text="hola alice",
            response_to=(bob, message["event_id"]),
        )
        self.assertEqual(reply["state"], "entregado")
        [answer] = alice.page(after=0, limit=10)
        body = answer["message"]["payload"]["body"]
        self.assertEqual(body["response_context"], {"in_reply_to": message["event_id"]})
        self.assertEqual(
            alice.inspect(client_id="c", send_id=send_id)["state"], "entregado"
        )
        again = alice.send(
            client_id="c", send_id=send_id, thread_id=thread_id, text="hola bob"
        )
        self.assertEqual(again["state"], "entregado")
        self.assertEqual(len(bob.page(after=0, limit=10)), 1)

    def test_we_messages_go_to_the_beings_other_mailboxes(self) -> None:
        bob = self.channels["bob@host-b"]
        # alice@host-a is another being's mailbox: /we belongs to one being, so
        # the recipient refuses it terminally (same-being delivery is covered
        # in tests.test_tribe_membership).
        bob.we = ("alice@host-a",)
        sent = bob.send(
            client_id="c",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="al día",
            destination={"kind": "we"},
        )
        [leg] = sent["recipients"]
        self.assertEqual(leg["recipient"], "alice@host-a")
        self.assertEqual(
            (leg["state"], leg["last_error"]), ("fallo", "we_foreign_being")
        )
        self.assertEqual(self.channels["alice@host-a"].page(after=0, limit=10), [])

    def test_migration_keeps_the_old_channel_readable_and_reachable(self) -> None:
        class Legacy:
            def __init__(self) -> None:
                self.rows = [
                    {
                        "inbox_sequence": 7,
                        "message": {
                            "event_id": str(uuid.uuid4()),
                            "being_ref": BOB,
                            "text": "viejo",
                        },
                    },
                    {
                        "inbox_sequence": 9,
                        "message": {
                            "event_id": str(uuid.uuid4()),
                            "being_ref": BOB,
                            "text": "viejo2",
                        },
                    },
                ]
                self.sent: list[dict[str, Any]] = []

            def page(self, *, after: int, limit: int) -> list[dict[str, Any]]:
                return [row for row in self.rows if row["inbox_sequence"] > after][
                    :limit
                ]

            def send(self, **kwargs: Any) -> dict[str, Any]:
                self.sent.append(kwargs)
                return {"state": "submitted"}

        legacy = Legacy()
        alice = self.channels["alice@host-a"]
        alice.legacy = legacy
        alice.legacy_targets = lambda destination: ["dm:being:v1:" + "C" * 43]
        rows = alice.page(after=0, limit=10)
        self.assertEqual([row["message"]["text"] for row in rows], ["viejo", "viejo2"])
        self.assertEqual(alice.page(after=0, limit=10), rows)  # imported once
        self.assertEqual(alice.message(rows[0]["message"]["event_id"])["text"], "viejo")
        sent = alice.send(
            client_id="c",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="a todos",
        )
        states = {leg["recipient"]: leg["state"] for leg in sent["recipients"]}
        self.assertEqual(states["bob@host-b"], "entregado")
        self.assertEqual(states["dm:being:v1:" + "C" * 43], "legacy_submitted")
        self.assertEqual(legacy.sent[0]["destination"]["kind"], "being")

    def test_echo_runs_after_the_send_and_never_gates_it(self) -> None:
        published: list[Any] = []
        done = threading.Event()

        def echo(record: Any) -> None:
            published.append(record)
            done.set()

        alice = self.channels["alice@host-a"]
        alice.echo = echo
        send_id = str(uuid.uuid4())
        sent = alice.send(
            client_id="c", send_id=send_id, thread_id=str(uuid.uuid4()), text="visible"
        )
        self.assertEqual(sent["state"], "entregado")
        self.assertTrue(done.wait(5))
        self.assertEqual(published[0]["text"], "visible")
        for _ in range(50):
            if (
                alice.inspect(client_id="c", send_id=send_id)["echo"]["state"]
                == "published"
            ):
                break
            threading.Event().wait(0.05)
        self.assertEqual(
            alice.inspect(client_id="c", send_id=send_id)["echo"]["state"], "published"
        )

        def broken(record: Any) -> None:
            raise ConnectionError("telegram down")

        alice.echo = broken
        other = str(uuid.uuid4())
        self.assertEqual(
            alice.send(
                client_id="c", send_id=other, thread_id=str(uuid.uuid4()), text="igual"
            )["state"],
            "entregado",
        )
        for _ in range(50):
            echo_state = alice.inspect(client_id="c", send_id=other)["echo"]
            if echo_state["error"] is not None:
                break
            threading.Event().wait(0.05)
        # A failed attempt stays a durable job and is retried, never dropped.
        self.assertEqual(echo_state, {"state": "pending", "error": "ConnectionError"})

    def wait_echo(self, channel: Any, send_id: str, state: str) -> dict[str, Any]:
        for _ in range(100):
            found = channel.inspect(client_id="c", send_id=send_id)["echo"]
            if found is not None and found["state"] == state:
                return found
            threading.Event().wait(0.05)
        return channel.inspect(client_id="c", send_id=send_id)["echo"]

    def test_the_echo_of_a_direct_send_says_to_whom_it_went(self) -> None:
        alice = self.channels["alice@host-a"]
        echoed: list[dict[str, Any]] = []
        alice.echo = lambda record: echoed.append(dict(record))
        names = {BOB: "Bob"}
        alice.name_of = names.get

        def send(destination: Any) -> dict[str, Any]:
            send_id = str(uuid.uuid4())
            alice.send(
                client_id="c",
                send_id=send_id,
                thread_id=str(uuid.uuid4()),
                text="hola",
                destination=destination,
            )
            self.wait_echo(alice, send_id, "published")
            return echoed[-1]

        direct = {"kind": "being", "being_ref": BOB}
        self.assertEqual(send(direct)["to"], "Bob")
        self.assertNotIn("to", send(None))
        # A being that the owner did not name: nothing is made up.
        names.clear()
        self.assertNotIn("to", send(direct))

    def test_echo_is_durable_retried_and_alerted(self) -> None:
        import sqlite3

        from daimon_matrix import mailbox as module

        attempts: list[Any] = []
        down = True

        def flaky(record: Any) -> None:
            attempts.append(record)
            if down:
                raise ConnectionError("gateway down")

        alice = self.channels["alice@host-a"]
        alice.echo = flaky
        send_id = str(uuid.uuid4())
        alice.send(
            client_id="c", send_id=send_id, thread_id=str(uuid.uuid4()), text="eco"
        )
        self.assertEqual(
            self.wait_echo(alice, send_id, "pending")["error"], "ConnectionError"
        )
        store = alice.mailbox._store
        with store.transaction() as db:
            db.execute("UPDATE echo SET next_ms=0 WHERE send_id=?", (send_id,))
        down = False
        # The host's retry loop (or a restart) takes the persisted job again;
        # the record is the original one, so the publication is the same.
        self.assertEqual(alice.retry_echoes(), 1)
        self.assertEqual(self.wait_echo(alice, send_id, "published")["error"], None)
        self.assertEqual(attempts[0], attempts[-1])
        self.assertEqual(attempts[-1]["text"], "eco")
        now = module._now_ms()
        self.assertEqual(alice.mailbox.echo_health(now_ms=now)["state"], "healthy")

        # Past its deadline an unconfirmed echo is recorded as failed and the
        # monitor reports it; the send itself is never repeated.
        down = True
        late = str(uuid.uuid4())
        alice.send(client_id="c", send_id=late, thread_id=str(uuid.uuid4()), text="x")
        self.wait_echo(alice, late, "pending")
        with store.transaction() as db:
            db.execute(
                "UPDATE echo SET next_ms=0, not_after_ms=1 WHERE send_id=?", (late,)
            )
        alice.retry_echoes()
        self.assertEqual(
            self.wait_echo(alice, late, "failed"),
            {"state": "failed", "error": "echo_deadline_expired"},
        )
        self.assertEqual(
            alice.mailbox.echo_health(now_ms=module._now_ms()),
            {"schema": "dm.monitor.mailbox-echo/v1", "state": "mailbox_echo_failed"},
        )
        stale = alice.mailbox.echo_health(
            now_ms=module._now_ms() + 2 * 86_400_000, stale_after_ms=1
        )
        self.assertEqual(stale["state"], "healthy")
        del sqlite3

    def test_echo_left_pending_by_an_earlier_release_is_reported(self) -> None:
        import sqlite3

        path = Path(self.tmp.name) / "old.sqlite"
        db = sqlite3.connect(path)
        db.executescript(
            "CREATE TABLE echo (send_id TEXT PRIMARY KEY, state TEXT NOT NULL"
            " CHECK (state IN ('pending', 'published', 'failed')), error TEXT);"
            "INSERT INTO echo VALUES ('s1', 'pending', NULL);"
            "INSERT INTO echo VALUES ('s2', 'published', NULL);"
        )
        db.commit()
        db.close()
        alice = self.channels["alice@host-a"]
        migrated = Mailbox(
            path,
            address="alice@host-a",
            signer=alice.signer,
            directory=alice.mailbox.directory,
        )
        self.addCleanup(migrated.close)
        self.assertEqual(
            migrated.echo_of("s1"),
            {"state": "failed", "error": "echo_record_unavailable"},
        )
        self.assertEqual(migrated.echo_of("s2"), {"state": "published", "error": None})


CAROL = "dm:being:v1:" + b64url(b"c" * 32)


class ReplyAudienceTests(unittest.TestCase):
    """A reply keeps the parent's audience exactly, or nothing is sent.

    Regression for the 2026-12-03 incident: a reply to a signed direct message
    went out as a tribe message to every member mailbox.
    """

    HOMES: ClassVar[dict[str, str]] = {
        ALICE: "alice@host-a",
        BOB: "bob@host-b",
        CAROL: "carol@host-c",
    }
    BODIES: ClassVar[dict[str, str]] = {
        ALICE: "alice-claude",
        BOB: "bob-codex",
        CAROL: "carol-hermes",
    }

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.seeds = {being: generate_ed25519_seed() for being in self.HOMES}
        homes, bodies, seeds = self.HOMES, self.BODIES, self.seeds
        addresses = {address: being for being, address in homes.items()}

        class Tribe:
            def address_being(self, address: str) -> str | None:
                return addresses.get(address)

            def mailbox_key(self, address: str) -> bytes | None:
                being = addresses.get(address)
                return None if being is None else ed25519_public(seeds[being])

            def author_key(self, being_ref: str, embodiment_id: str) -> bytes | None:
                if bodies.get(being_ref) != embodiment_id:
                    return None
                return ed25519_public(seeds[being_ref])

            def is_member(self, being_ref: str) -> bool:
                return being_ref in homes

        directory = Tribe()
        self.mailboxes: dict[str, Mailbox] = {}
        self.channels: dict[str, MailboxChannel] = {}

        def transport(recipient: str, wire: Any, payload: bytes) -> Any:
            return self.mailboxes[recipient].intake(wire, payload)

        def recipients(destination: Any) -> list[str]:
            # The same resolution compose_mailbox uses: a destination is its
            # being's home mailbox, no destination is every member mailbox.
            if destination is not None:
                home = homes.get(destination.get("being_ref", ""))
                return [] if home is None else [home]
            return list(homes.values())

        for being, address in homes.items():
            mailbox = Mailbox(
                root / f"{address}.sqlite",
                address=address,
                signer=seed_signer(seeds[being]),
                directory=directory,
            )
            outbox = Outbox(
                root / f"{address}-out.sqlite",
                sender=address,
                directory=directory,
                transport=transport,
            )
            self.mailboxes[address] = mailbox
            self.channels[being] = MailboxChannel(
                mailbox=mailbox,
                outbox=outbox,
                author={"being_ref": being, "embodiment_id": bodies[being]},
                signer=seed_signer(seeds[being]),
                recipients=recipients,
                policy={"channel": "tribe"},
            )

    def tearDown(self) -> None:
        for channel in self.channels.values():
            channel.mailbox.close()
            channel.outbox.close()
        self.tmp.cleanup()

    def inbox(self, being: str) -> list[dict[str, Any]]:
        return [
            row["message"]
            for row in self.channels[being].page(after=0, limit=100, thread_id=None)
        ]

    def original(
        self, destination: dict[str, Any] | None
    ) -> tuple[str, dict[str, Any]]:
        thread_id = str(uuid.uuid4())
        self.channels[ALICE].send(
            client_id="c",
            send_id=str(uuid.uuid4()),
            thread_id=thread_id,
            text="original",
            destination=destination,
        )
        [parent] = self.inbox(BOB)
        return thread_id, parent

    def reply(
        self, thread_id: str, parent: dict[str, Any], **changes: Any
    ) -> dict[str, Any]:
        bob = self.channels[BOB]
        return bob.send(
            **{
                "client_id": "c",
                "send_id": str(uuid.uuid4()),
                "thread_id": thread_id,
                "text": "answer",
                "response_to": (bob, parent["event_id"]),
                **changes,
            }
        )

    def test_reply_to_a_being_direct_goes_only_to_its_author(self) -> None:
        thread_id, parent = self.original({"kind": "being", "being_ref": BOB})
        self.assertEqual(parent["scope"], "direct")
        self.assertEqual(self.inbox(CAROL), [])
        sent = self.reply(thread_id, parent)
        self.assertEqual(
            [leg["recipient"] for leg in sent["recipients"]], ["alice@host-a"]
        )
        self.assertEqual(self.inbox(CAROL), [])
        [answer] = self.inbox(ALICE)
        self.assertEqual(answer["scope"], "direct")
        self.assertEqual(answer["from"], "bob@host-b")
        self.assertEqual(answer["payload"]["intent"]["thread_id"], thread_id)
        body = answer["payload"]["body"]
        self.assertEqual(body["destination"], {"kind": "being", "being_ref": ALICE})
        self.assertEqual(body["response_context"], {"in_reply_to": parent["event_id"]})

    def test_reply_to_a_body_direct_keeps_body_granularity(self) -> None:
        thread_id, parent = self.original(
            {"kind": "body", "being_ref": BOB, "embodiment_id": "bob-codex"}
        )
        sent = self.reply(thread_id, parent)
        self.assertEqual(
            [leg["recipient"] for leg in sent["recipients"]], ["alice@host-a"]
        )
        self.assertEqual(self.inbox(CAROL), [])
        [answer] = self.inbox(ALICE)
        self.assertEqual(answer["scope"], "direct")
        self.assertEqual(
            answer["payload"]["body"]["destination"],
            {"kind": "body", "being_ref": ALICE, "embodiment_id": "alice-claude"},
        )

    def test_reply_to_a_group_message_stays_a_group_reply(self) -> None:
        thread_id, parent = self.original(None)
        self.assertEqual(parent["scope"], "tribe")
        sent = self.reply(thread_id, parent)
        self.assertEqual(
            sorted(leg["recipient"] for leg in sent["recipients"]),
            ["alice@host-a", "carol@host-c"],
        )
        for being in (ALICE, CAROL):
            answers = [
                row
                for row in self.inbox(being)
                if row["payload"]["body"]["response_context"] is not None
            ]
            self.assertEqual(len(answers), 1)
            self.assertEqual(answers[0]["scope"], "tribe")
            self.assertIsNone(answers[0]["payload"]["body"]["destination"])
            self.assertEqual(
                answers[0]["payload"]["body"]["response_context"],
                {"in_reply_to": parent["event_id"]},
            )

    def test_explicit_destination_matching_the_parent_is_accepted(self) -> None:
        thread_id, parent = self.original({"kind": "being", "being_ref": BOB})
        sent = self.reply(
            thread_id, parent, destination={"kind": "being", "being_ref": ALICE}
        )
        self.assertEqual(
            [leg["recipient"] for leg in sent["recipients"]], ["alice@host-a"]
        )

    def assert_nothing_sent(self, send: Any, code: str) -> None:
        bob = self.channels[BOB]
        before = {being: len(self.inbox(being)) for being in (ALICE, CAROL)}
        with self.assertRaises(MailboxError) as raised:
            send()
        self.assertEqual(str(raised.exception), code)
        self.assertEqual(bob.outbox._store.read("SELECT count(*) FROM outbox")[0][0], 0)
        self.assertEqual(
            {being: len(self.inbox(being)) for being in (ALICE, CAROL)}, before
        )

    def test_unresolvable_reply_audience_fails_closed_without_sending(self) -> None:
        thread_id, parent = self.original({"kind": "being", "being_ref": BOB})
        self.assert_nothing_sent(
            lambda: self.reply(
                thread_id, parent, destination={"kind": "being", "being_ref": CAROL}
            ),
            "tribe_reply_destination_mismatch",
        )
        self.assert_nothing_sent(
            lambda: self.reply(thread_id, parent, destination={"kind": "we"}),
            "tribe_reply_destination_mismatch",
        )
        self.assert_nothing_sent(
            lambda: self.reply(str(uuid.uuid4()), parent),
            "tribe_reply_thread_mismatch",
        )
        self.assert_nothing_sent(
            lambda: self.reply(thread_id, {**parent, "event_id": str(uuid.uuid4())}),
            "tribe_reply_parent_unknown",
        )
        self.assert_nothing_sent(
            lambda: self.reply(
                thread_id,
                parent,
                response_to=(self.channels[CAROL], parent["event_id"]),
            ),
            "tribe_reply_channel_mismatch",
        )

    def test_a_direct_parent_without_a_signed_destination_is_refused(self) -> None:
        # Authentic but inconsistent: scope direct with no destination selector.
        thread_id, message_id = str(uuid.uuid4()), str(uuid.uuid4())
        payload = text_payload("sin destino")
        wire = seal(
            signer=seed_signer(self.seeds[ALICE]),
            sender="alice@host-a",
            recipient="bob@host-b",
            author={"being_ref": ALICE, "embodiment_id": "alice-claude"},
            payload=payload,
            scope="direct",
            message_id=message_id,
            conversation_id=thread_id,
        )
        self.mailboxes["bob@host-b"].intake(wire, payload)
        [parent] = self.inbox(BOB)
        self.assert_nothing_sent(
            lambda: self.reply(thread_id, parent), "tribe_reply_audience_unresolved"
        )

    def test_a_legacy_parent_without_its_audience_is_refused(self) -> None:
        bob = self.channels[BOB]
        message_id = str(uuid.uuid4())
        bob.mailbox.import_legacy({"event_id": message_id, "being_ref": ALICE}, 1)
        self.assert_nothing_sent(
            lambda: self.reply(str(uuid.uuid4()), {"event_id": message_id}),
            "tribe_reply_audience_unresolved",
        )

    def test_owner_reply_method_reports_the_unresolved_audience(self) -> None:
        from types import SimpleNamespace

        from daimon_matrix.service import HostedWeave, ServiceError

        _, parent = self.original({"kind": "being", "being_ref": BOB})
        bob = self.channels[BOB]
        context = SimpleNamespace(
            client_channels={"test": frozenset({"tribe"})},
            channels={"tribe": bob},
            deliveries={"tribe": bob},
        )
        service = SimpleNamespace(
            _messaging_context=lambda: context,
            _messaging_guard=lambda *args: lambda: None,
        )
        request = {
            "channel_id": "tribe",
            "received_channel_id": "tribe",
            "send_id": str(uuid.uuid4()),
            "message_id": parent["event_id"],
            "text": "answer",
        }
        sent = HostedWeave._messaging_reply(service, request, client_id="test")
        self.assertEqual(
            [leg["recipient"] for leg in sent["recipients"]], ["alice@host-a"]
        )
        self.assertEqual(self.inbox(CAROL), [])
        with (
            patch.object(bob, "message", return_value={**parent, "scope": "we"}),
            self.assertRaises(ServiceError) as raised,
        ):
            HostedWeave._messaging_reply(
                service,
                {**request, "send_id": str(uuid.uuid4())},
                client_id="test",
            )
        self.assertEqual(raised.exception.code, "messaging_reply_audience_unresolved")
        self.assertEqual(self.inbox(CAROL), [])


class ComposeTests(unittest.TestCase):
    def test_compose_binds_the_local_body_and_resolves_homes(self) -> None:
        lane = FakeLane()
        seed = lane.seeds["bob-codex"]
        lane.authority = lane._active(BOB)
        lane.authority.manifest.being_ref = BOB
        lane.authority.credentials["cred:bob-codex"]["body"]["signing_key"][
            "key_id"
        ] = "k1"
        lane.local_embodiment_id = "bob-codex"
        lane.local_credential_id = "cred:bob-codex"
        lane._active = lambda being: (
            lane.authority if being == BOB else (_ for _ in ()).throw(ValueError())
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binding = bind_address(
                signer=seed_signer(seed),
                address="bob@host-b",
                being_ref=BOB,
                mailbox_key=ed25519_public(seed),
            )
            del binding  # the host now signs and publishes its own binding
            signed: list[str] = []

            def sign(key_id: str, preimage: bytes) -> bytes:
                signed.append(key_id)
                return seed_signer(seed)(preimage)

            host, channel = compose_mailbox(
                {
                    "address": "bob@host-b",
                    "listen": {"host": "127.0.0.1", "port": 0},
                    "store": "mailbox.sqlite",
                    "outbox_store": "outbox.sqlite",
                    "bindings": "bindings.json",
                    "homes": [{"being_ref": BOB, "address": "bob@host-b"}],
                    "routes": [
                        {
                            "address": "bob@host-b",
                            "endpoint": "http://127.0.0.1:1/dm-mailbox/v1/intake",
                        }
                    ],
                },
                root=root,
                lane=lane,
                tribe_ref="tribe",
                sign=sign,
                clock=lambda: 1,
            )
            try:
                # Where an address answers is known apart from whose it is.
                own = "http://127.0.0.1:1/dm-mailbox/v1/intake"
                self.assertEqual(host.directory.route("bob@host-b"), own)
                self.assertTrue(channel.routed("bob@host-b"))
                self.assertFalse(channel.routed("bob@host-c"))
                self.assertEqual(channel.recipients(None), ["bob@host-b"])
                self.assertEqual(
                    channel.recipients({"kind": "being", "being_ref": ALICE}), []
                )
                self.assertEqual(channel.signer(b"x"), seed_signer(seed)(b"x"))
                self.assertEqual(signed, ["k1", "k1"])  # own binding, then the probe
            finally:
                host.mailbox.close()
                host.outbox.close()
                assert host.directory is not None
                host.directory.close()


if __name__ == "__main__":
    unittest.main()
