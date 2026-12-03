#!/usr/bin/env python3
"""Mailbox cutover regressions for the 2026-12-01/02 tribe outage.

(A) A tribe channel served by a mailbox sends without the legacy reader gate.
(B) A receiver adopts a sender's newer signed authority when it is a verified
    successor of the epoch it already trusts; forks and forgeries stay refused.
"""

from __future__ import annotations

import copy
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from typing import Any

from daimon_matrix.canonical import b64url
from daimon_matrix.identity import ed25519_public
from daimon_matrix.authority_epochs import create_embodiment_enrollment
from daimon_matrix.identity import (
    create_embodiment_credential,
    create_incarnation_authorization,
    x25519_public,
)
from daimon_matrix.mailbox import (
    ADOPTION_SCHEMA,
    INTAKE_PATH,
    TERMINAL_REFUSALS,
    IntakeServer,
    LaneDirectory,
    Mailbox,
    MailboxError,
    Outbox,
    _verified,
    bind_address,
    compose_mailbox,
    seal,
    seed_signer,
)
from daimon_matrix.weave import BeingManifest
from tests.test_dm022_ledger import NOW, RootLedgerFixture, seed, transport

AUTHORITY_SCHEMA = "dm.operator.authority/v1"


class Lane:
    """The receiver's trusted view: one known being at its adopted epoch."""

    def __init__(self, authority: Any) -> None:
        self.authority = authority
        self.members = [
            {"principal_id": authority.manifest.being_ref, "state": "active"}
        ]

    def _active(self, being_ref: str) -> Any:
        if being_ref != self.authority.manifest.being_ref:
            raise ValueError("unknown being")
        return self.authority

    def snapshot(self, tribe_ref: str, at_ms: int) -> Any:
        snapshot = type("Snapshot", (), {})()
        snapshot.value = {"members": self.members}
        return snapshot


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class AuthorityAdoptionTests(RootLedgerFixture):
    def setUp(self) -> None:
        super().setUp()
        self.being = self.state.being_ref
        self.lane = Lane(self.authority)
        self.mailbox_seed = seed("receiver-mailbox")
        self.store = self.root_path / "receiver-mailbox.sqlite"
        self.directory = self.open_directory()
        # The sender's mailbox is served by a body the receiver already trusts.
        self.directory.add(
            bind_address(
                signer=seed_signer(self.signing_seeds["legion"]),
                address="alice@host-a",
                being_ref=self.being,
                mailbox_key=ed25519_public(self.signing_seeds["legion"]),
            )
        )
        self.mailbox = Mailbox(
            self.store,
            address="bob@host-b",
            signer=seed_signer(self.mailbox_seed),
            directory=self.directory,
        )
        self.addCleanup(self.mailbox.close)

    def open_directory(self) -> LaneDirectory:
        directory = LaneDirectory(
            lane=self.lane,
            tribe_ref="tribe",
            bindings=[],
            clock=lambda: NOW,
            store=self.store,
            signer=seed_signer(self.mailbox_seed),
        )
        self.addCleanup(directory.close)
        return directory

    def document(self, authority: Any) -> dict[str, Any]:
        return {
            "schema": AUTHORITY_SCHEMA,
            "control_artifacts": [self.genesis],
            "control_head": authority.state.head,
            "manifest": authority.manifest.value,
            "credentials": list(authority.credentials.values()),
            "incarnations": list(authority.incarnations.values()),
        }

    def enroll(self, label: str) -> tuple[dict[str, Any], bytes, str]:
        """Root-sign one new sibling body: the sender's next manifest revision."""
        signing = seed(f"{label}-signing")
        origin = {
            "body_ref": f"cluster:{label}:alice",
            "embodiment_id": f"embodiment:{label}",
            "incarnation_id": f"incarnation:{label}:0",
            "principal_id": f"alice@{label}",
        }
        credential = create_embodiment_credential(
            self.state,
            self.root_seeds,
            signing,
            x25519_public(seed(f"{label}-encryption")),
            embodiment_id=origin["embodiment_id"],
            body_ref=origin["body_ref"],
            purposes=["dm.we", "messages"],
            valid_from_ms=NOW - 100,
            valid_until_ms=NOW + 100_000,
            transport_principals=[
                dict(transport(label, origin["principal_id"]), scheme="dm-peer-v1")
            ],
        )
        incarnation = create_incarnation_authorization(
            credential,
            signing,
            incarnation_id=origin["incarnation_id"],
            incarnation_sequence=0,
            started_at_ms=NOW - 10,
        )
        manifest = copy.deepcopy(dict(self.manifest.value))
        manifest["revision"] += 1
        manifest["embodiments"].append(
            {
                "body_ref": origin["body_ref"],
                "embodiment_credential_id": credential["artifact_id"],
                "embodiment_id": origin["embodiment_id"],
                "incarnation_authorization_id": incarnation["artifact_id"],
                "incarnation_id": origin["incarnation_id"],
                "status": "active",
            }
        )
        manifest["embodiments"].sort(
            key=lambda row: (row["embodiment_id"], row["incarnation_id"])
        )
        transition = create_embodiment_enrollment(
            self.manifest,
            BeingManifest.from_value(manifest),
            request_id="dm:rebirth-request:v1:" + b64url(seed(f"{label}-request")),
            **origin,
            embodiment_credential_id=credential["artifact_id"],
            incarnation_authorization_id=incarnation["artifact_id"],
            root_seeds=self.root_seeds[:2],
            issued_at_ms=NOW,
        )
        previous = self.document(self.authority)
        current = {
            **previous,
            "manifest": manifest,
            "credentials": [*previous["credentials"], credential],
            "incarnations": [*previous["incarnations"], incarnation],
        }
        history = [
            {
                **{key: value for key, value in previous.items() if key != "schema"},
                "successor": transition,
            }
        ]
        return (
            {"document": current, "history": history},
            signing,
            origin["embodiment_id"],
        )

    def wire(self, signing: bytes, embodiment_id: str, payload: bytes) -> Any:
        return seal(
            signer=seed_signer(signing),
            sender="alice@host-a",
            recipient="bob@host-b",
            author={"being_ref": self.being, "embodiment_id": embodiment_id},
            payload=payload,
        )

    def test_valid_successor_is_adopted_durably_and_its_message_accepted(
        self,
    ) -> None:
        publication, signing, body = self.enroll("sibling")
        wire = self.wire(signing, body, b"hola")
        with self.assertRaises(MailboxError) as refused:
            self.mailbox.intake(wire, b"hola")
        # Retryable, not the old terminal bad_signature: the outbox keeps it.
        self.assertEqual(refused.exception.code, "unknown_author")
        self.assertNotIn("unknown_author", TERMINAL_REFUSALS)
        self.assertTrue(self.directory.wants_refresh())

        receipt = self.directory.adopt(publication, source="test")
        assert receipt is not None
        body_value = receipt["receipt"]
        self.assertEqual(body_value["schema"], ADOPTION_SCHEMA)
        self.assertEqual(
            (body_value["previous_revision"], body_value["manifest_revision"]), (1, 2)
        )
        self.assertEqual(body_value["previous_manifest_hash"], self.manifest.digest)
        self.assertTrue(
            _verified(
                ed25519_public(self.mailbox_seed),
                ADOPTION_SCHEMA,
                body_value,
                receipt["signature"],
            )
        )
        self.assertFalse(self.directory.wants_refresh())
        self.assertEqual(
            self.mailbox.intake(wire, b"hola")["receipt"]["state"], "entregado"
        )
        # Adopting the same publication again is a no-op with no new receipt.
        self.assertIsNone(self.directory.adopt(publication))
        self.assertEqual(len(self.directory.adoptions()), 1)

        # Durable: a restarted directory over the same store keeps the epoch.
        restarted = self.open_directory()
        self.assertEqual(
            restarted.author_key(self.being, body), ed25519_public(signing)
        )
        self.assertEqual(restarted.adoptions(), [receipt])

    def test_forked_forged_and_unknown_successors_stay_refused(self) -> None:
        first, _, _ = self.enroll("sibling")
        fork, fork_signing, fork_body = self.enroll("other")
        forged = copy.deepcopy(first)
        forged["history"][0]["successor"]["signatures"][0]["value"] = b64url(bytes(64))
        with self.assertRaises(MailboxError) as refused:
            self.directory.adopt(forged)
        self.assertEqual(refused.exception.code, "authority_unverified")
        stranger = copy.deepcopy(first)
        stranger["document"]["manifest"]["being_ref"] = "dm:being:v1:" + "Z" * 43
        with self.assertRaises(MailboxError) as refused:
            self.directory.adopt(stranger)
        self.assertEqual(refused.exception.code, "authority_being_unknown")
        with self.assertRaises(MailboxError) as refused:
            self.directory.adopt({"document": first["document"], "history": []})
        self.assertEqual(refused.exception.code, "authority_not_successor")

        self.assertIsNotNone(self.directory.adopt(first))
        # A second, equally root-signed successor of the old epoch is a fork of
        # the adopted chain: refused, and its body never becomes an author.
        with self.assertRaises(MailboxError) as refused:
            self.directory.adopt(fork)
        self.assertEqual(refused.exception.code, "authority_not_successor")
        self.assertIsNone(self.directory.author_key(self.being, fork_body))
        with self.assertRaises(MailboxError) as refused:
            self.mailbox.intake(self.wire(fork_signing, fork_body, b"x"), b"x")
        self.assertEqual(refused.exception.code, "unknown_author")
        self.assertEqual(len(self.directory.adoptions()), 1)

    def test_runtime_that_caught_up_supersedes_a_stored_adoption(self) -> None:
        publication, signing, body = self.enroll("sibling")
        self.directory.adopt(publication)
        # An operator adoption later moves the runtime to the same epoch.
        from daimon_matrix.operator_messaging import public_authority_history

        self.lane.authority = public_authority_history(
            publication["document"], publication["history"]
        ).active
        restarted = self.open_directory()
        self.assertEqual(restarted._adopted, {})
        self.assertEqual(
            restarted.author_key(self.being, body), ed25519_public(signing)
        )

    def test_published_authority_is_adopted_on_fetch_and_the_outbox_recovers(
        self,
    ) -> None:
        publication, signing, body = self.enroll("sibling")
        # The recipient mailbox is served by a trusted body, so its receipts verify.
        served_by = self.signing_seeds["daimonmatrix"]
        self.directory.add(
            bind_address(
                signer=seed_signer(served_by),
                address="bob@host-b",
                being_ref=self.being,
                mailbox_key=ed25519_public(served_by),
            )
        )
        recipient = Mailbox(
            self.root_path / "served.sqlite",
            address="bob@host-b",
            signer=seed_signer(served_by),
            directory=self.directory,
        )
        self.addCleanup(recipient.close)
        clock = Clock()
        outbox = Outbox(
            self.root_path / "sender-outbox.sqlite",
            sender="alice@host-a",
            directory=self.directory,
            transport=lambda _, wire, payload: recipient.intake(wire, payload),
            clock=clock,
        )
        self.addCleanup(outbox.close)
        outbox.send(self.wire(signing, body, b"hola"), b"hola")
        [first] = outbox.deliver_due()
        self.assertEqual(
            (first["state"], first["error"]), ("enviado", "unknown_author")
        )
        self.assertTrue(first["retrying"])

        # The sender host publishes its signed authority next to its bindings.
        server = IntakeServer(("127.0.0.1", 0), {}, authorities=[publication])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}{INTAKE_PATH}"
            self.assertEqual(self.directory.fetch(url), 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)
        [adoption] = self.directory.adoptions()
        self.assertEqual(adoption["receipt"]["source"], url)
        clock.now += 3600
        [second] = outbox.deliver_due()
        self.assertEqual(second["state"], "entregado")


class UnselectedReaderGateTests(unittest.TestCase):
    """A real controlled, unselected reader gate does not block mailbox sends."""

    controlled_readers = True

    def setUp(self) -> None:
        from tests import test_group_messaging_runtime as group_fixtures

        group_fixtures.GroupRuntimeTests.setUp(self)

    def compose(self, lane: Any, root: Path, address: str, routes: list) -> Any:
        def sign(key_id: str, preimage: bytes) -> bytes:
            return seed_signer(lane.signer.seed)(preimage)

        homes = [
            {"being_ref": group.lane.being_ref, "address": home}
            for group, home in zip(
                self.groups, ("alice@host-a", "bob@host-b"), strict=True
            )
        ]
        return compose_mailbox(
            {
                "address": address,
                "listen": {"host": "127.0.0.1", "port": 0},
                "store": f"{address}.sqlite",
                "outbox_store": f"{address}-outbox.sqlite",
                "bindings": "bindings.json",
                "homes": homes,
                "routes": routes,
            },
            root=root,
            lane=lane,
            tribe_ref=self.fixture.tribe_ref,
            sign=sign,
            clock=lane.clock,
            legacy=self.groups[0] if address == "alice@host-a" else self.groups[1],
        )

    def test_unselected_gate_and_mailbox_send_succeeds(self) -> None:
        from daimon_matrix.local_api import create_capability, create_request
        from daimon_matrix.service import (
            HostedWeave,
            MessagingServiceContext,
            ReceivingServiceContext,
        )

        sender, receiver = self.groups
        self.assertTrue(sender.controlled_readers)
        snapshot = sender.lane.snapshot(self.fixture.tribe_ref, sender.lane.clock())
        peer_rows = [
            row
            for row in sender.lane.audience(snapshot)
            if row["being_ref"] == receiver.lane.being_ref
        ]
        self.assertTrue(peer_rows)
        # The legacy gate is unselected: no peer reader is ready on that path.
        self.assertFalse(
            any(sender.egress.reader_ready("tribe", row) for row in peer_rows)
        )

        root = Path(tempfile.mkdtemp(dir=self.fixture.journey.root))
        stopping = threading.Event()
        bob_host, _ = self.compose(
            receiver.lane,
            root,
            "bob@host-b",
            [{"address": "bob@host-b", "endpoint": "http://127.0.0.1:1/x"}],
        )
        server, threads = bob_host.start(stopping)
        self.addCleanup(lambda: [thread.join(5) for thread in threads])
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(stopping.set)
        endpoint = f"http://127.0.0.1:{server.server_address[1]}{INTAKE_PATH}"
        alice_host, channel = self.compose(
            sender.lane,
            root,
            "alice@host-a",
            [{"address": "bob@host-b", "endpoint": endpoint}],
        )
        for host in (alice_host, bob_host):
            self.addCleanup(host.mailbox.close)
            self.addCleanup(host.outbox.close)
            self.addCleanup(host.directory.close)
        alice_host.refresh()  # reads bob's published binding
        bob_host.directory.add(alice_host.bindings[0])

        messaging = create_capability(
            b"m" * 32,
            client_id="client:host:synthetic:messaging",
            methods=["messaging.send"],
            not_before_ms=0,
            not_after_ms=2**53 - 1,
        )
        controller = create_capability(
            b"c" * 32,
            client_id="client:host:synthetic:receiving-controller",
            methods=["runtime.reader-selection"],
            not_before_ms=0,
            not_after_ms=2**53 - 1,
        )
        service = HostedWeave(
            sender.ledger,
            sender.signer,
            {cap.capability_id: cap for cap in (messaging, controller)},
            sender.lane.clock,
            "dm:runtime:v1:" + "A" * 43,
            "synthetic",
            communication=sender.communication,
            messaging=MessagingServiceContext(
                channels={"tribe": channel},
                deliveries={"tribe": channel},
                client_channels={messaging.client_id: frozenset({"tribe"})},
            ),
            receiving=ReceivingServiceContext(
                controller.capability_id, {"tribe": sender}
            ),
        )
        send_id = str(uuid.uuid4())
        response = service.handle(
            create_request(
                messaging,
                request_id=str(uuid.uuid4()),
                issued_at_ms=self.fixture.now,
                method="messaging.send",
                params={
                    "channel_id": "tribe",
                    "send_id": send_id,
                    "thread_id": str(uuid.uuid4()),
                    "text": "hola tribu",
                },
            )
        )
        self.assertTrue(response["ok"], response)
        result = response["result"]
        self.assertEqual(result["state"], "entregado")
        self.assertEqual(
            [(leg["recipient"], leg["state"]) for leg in result["recipients"]],
            [("bob@host-b", "entregado")],
        )
        [mail] = bob_host.mailbox.messages()
        self.assertEqual(mail["envelope"]["author"]["being_ref"], sender.lane.being_ref)
        # Still unselected: the send did not need (or change) the legacy gate.
        self.assertFalse(
            any(sender.egress.reader_ready("tribe", row) for row in peer_rows)
        )


if __name__ == "__main__":
    unittest.main()
