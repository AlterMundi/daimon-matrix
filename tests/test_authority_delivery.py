"""A body that was away learns its being's signed history from a sibling's refusal."""

from __future__ import annotations

import copy
import http.client
import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

from daimon_matrix import operator_runtime_upgrade as upgrade
from daimon_matrix.authority_delivery import (
    CHAIN_CONTENT_TYPE,
    PENDING_FILENAME,
    AuthorityChainError,
    chain_document,
    pending_status,
    read_pending,
    receive_chain,
    siblings_heard,
    verify_chain,
)
from daimon_matrix.canonical import canonical_bytes
from daimon_matrix.client import ClientConfig, LocalClient
from daimon_matrix.daemon import create_peer_http_server
from daimon_matrix.keystore import EncryptedKeystore
from daimon_matrix.native_egress import synthetic_visibility
from daimon_matrix.operator_bootstrap import _create
from daimon_matrix.operator_rebirth import (
    activate_target_runtime,
    aggregate_retirement,
    apply_activation_to_runtime_bundle,
    apply_retirement_to_runtime_bundle,
    authority_from_runtime_bundle,
    authorize_from_root_custody,
    create_retirement_intent,
    create_target_preparation,
    retirement_share_from_holder,
)
from daimon_matrix.peer_transport import seal_peer_payload
from daimon_matrix.runtime import HostedRuntime, load_runtime

LABELS = ("alpha", "beta", "delta", "gamma")
ROOT_PASSWORD = b"synthetic-root-password"


def clock() -> int:
    return time.time_ns() // 1_000_000


def free_ports(count: int) -> list[int]:
    sockets = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    try:
        return [int(item.getsockname()[1]) for item in sockets]
    finally:
        for item in sockets:
            item.close()


def fd(value: bytes) -> int:
    reader, writer = os.pipe()
    os.write(writer, value)
    os.close(writer)
    return reader


def password(label: str) -> bytes:
    return f"synthetic-{label}-password".encode()


class AuthorityDeliveryTests(unittest.TestCase):
    fixture: tempfile.TemporaryDirectory[str]
    ceremony: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = tempfile.TemporaryDirectory(prefix="dm-authority-delivery-")
        cls.addClassCleanup(cls.fixture.cleanup)
        base = Path(cls.fixture.name)
        profile = base / "profile.json"
        profile.write_bytes(
            canonical_bytes(
                {
                    "schema": "dm.operator.bootstrap-profile/v1",
                    "embodiments": [
                        {
                            "label": label,
                            "body_ref": f"codex:{label}:synthetic",
                            "principal_id": f"synthetic@{label}",
                            "listen_host": "127.0.0.1",
                            "listen_port": port,
                            "advertised_endpoint": (
                                f"http://127.0.0.1:{port}/dm-peer/v1"
                            ),
                        }
                        for label, port in zip(
                            LABELS, free_ports(len(LABELS)), strict=True
                        )
                    ],
                }
            )
        )
        cls.ceremony = base / "ceremony"
        _create(
            cls.ceremony,
            profile,
            fd(ROOT_PASSWORD),
            [f"{label}={fd(password(label))}" for label in LABELS],
        )

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="dm-authority-case-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.roots = {}
        for label in LABELS:
            parent = self.base / label
            parent.mkdir(mode=0o700)
            self.roots[label] = parent / "runtime"
            shutil.copytree(self.ceremony / "runtimes" / label, self.roots[label])
            (self.roots[label] / upgrade.LOCK).touch(mode=0o600)
        self.ids = {
            label: self.bundle(label)["local_origin"]["embodiment_id"]
            for label in LABELS
        }

    def bundle(self, label: str) -> dict[str, Any]:
        value: dict[str, Any] = json.loads(
            (self.roots[label] / "runtime.json").read_bytes()
        )
        return value

    def write_bundle(self, label: str, value: dict[str, Any]) -> None:
        (self.roots[label] / "runtime.json").write_bytes(canonical_bytes(value))

    def load(self, label: str) -> HostedRuntime:
        return load_runtime(
            self.roots[label],
            "runtime.json",
            lambda: bytearray(password(label)),
            clock=clock,
            egress=synthetic_visibility(clock=clock),
        )

    def sign_retirement(self, label: str, *retired: str) -> dict[str, Any]:
        """The holders sign; ``label`` is only where the predecessor is read."""
        base = authority_from_runtime_bundle(self.bundle(label))
        seeds = (
            EncryptedKeystore(self.ceremony / "offline/root-custody.json")
            .open(lambda: bytearray(ROOT_PASSWORD))
            .secrets
        )
        now = clock()
        intent = create_retirement_intent(
            base,
            sorted(self.ids[item] for item in retired),
            issued_at_ms=now,
            expires_at_ms=now + 60_000,
        )
        shares = []
        for name in sorted(k for k in seeds if k.startswith("root.signing"))[:2]:
            directory = self.base / f"holder-{uuid.uuid4().hex}"
            directory.mkdir(mode=0o700)
            EncryptedKeystore.create(
                directory / "holder.json",
                lambda: bytearray(ROOT_PASSWORD),
                control_head=base.state.head,
                secrets={"root.signing.v1:holder": seeds[name]},
            )
            shares.append(
                retirement_share_from_holder(
                    intent,
                    base,
                    directory / "holder.json",
                    lambda: bytearray(ROOT_PASSWORD),
                    observed_at_ms=now + 1,
                )
            )
        return aggregate_retirement(intent, base, shares, observed_at_ms=now + 2)

    def retire(self, *retired: str, known_by: tuple[str, ...]) -> None:
        transition = self.sign_retirement(known_by[0], *retired)
        for label in known_by:
            bundle = self.bundle(label)
            candidate = apply_retirement_to_runtime_bundle(bundle, transition)
            updated = EncryptedKeystore(self.roots[label] / "custody.json").rotate(
                lambda label=label: bytearray(password(label)),
                lambda label=label: bytearray(password(label)),
                expected_counter=bundle["keystore"]["counter"],
                control_head=candidate["control_head"],
            )
            candidate["keystore"]["counter"] = updated.counter
            self.write_bundle(label, candidate)

    def enroll(self, label: str, *, known_by: tuple[str, ...]) -> dict[str, Any]:
        """The holders sign a new body; only it and ``known_by`` learn of it."""
        predecessor = self.bundle(known_by[0])
        base = authority_from_runtime_bundle(predecessor)
        (port,) = free_ports(1)
        now = clock()
        targets = [
            *predecessor["peer_transport"]["targets"],
            next(
                row
                for other in LABELS
                if other != known_by[0]
                for row in self.bundle(other)["peer_transport"]["targets"]
                if row["embodiment_id"] == self.ids[known_by[0]]
            ),
        ]
        preparation_root = self.base / f"{label}-preparation"
        preparation = create_target_preparation(
            preparation_root,
            base,
            {
                "schema": "dm.operator.rebirth-target-profile/v1",
                "label": label,
                "body_ref": f"codex:{label}:synthetic",
                "principal_id": f"synthetic@{label}",
                "listen_host": "127.0.0.1",
                "listen_port": port,
                "advertised_endpoint": f"http://127.0.0.1:{port}/dm-peer/v1",
                "targets": sorted(targets, key=lambda row: row["embodiment_id"]),
            },
            lambda: bytearray(password(label)),
            created_at_ms=now,
            expires_at_ms=now + 60_000,
        )
        request = json.loads((preparation_root / "request.json").read_bytes())
        activation = authorize_from_root_custody(
            request,
            base,
            self.ceremony / "offline/root-custody.json",
            lambda: bytearray(ROOT_PASSWORD),
            issued_at_ms=now + 1,
        )
        package = self.base / f"{label}-package"
        activate_target_runtime(
            package,
            preparation_root,
            preparation,
            request,
            activation,
            predecessor,
            lambda: bytearray(password(label)),
        )
        for known in known_by:
            self.write_bundle(
                known,
                apply_activation_to_runtime_bundle(
                    self.bundle(known),
                    activation,
                    base,
                    target_endpoint=f"http://127.0.0.1:{port}/dm-peer/v1",
                ),
            )
        self.roots[label] = package / "runtime"
        (self.roots[label] / upgrade.LOCK).touch(mode=0o600)
        self.ids[label] = self.bundle(label)["local_origin"]["embodiment_id"]
        time.sleep(0.05)
        return activation

    @contextmanager
    def serving(self, label: str) -> Iterator[tuple[HostedRuntime, int]]:
        """The body's own runtime behind its real peer HTTP listener."""
        runtime = self.load(label)
        assert runtime.peer_listen is not None
        server = create_peer_http_server(runtime)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield runtime, runtime.peer_listen[1]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def pull(self, label: str, target: str) -> dict[str, Any]:
        """The ordinary signed local request that a sleep exchange makes."""
        runtime = self.load(label)
        client_root = self.roots[label] / "operator-clients/weave"
        client = LocalClient(
            self.roots[label] / "unused.sock",
            ClientConfig.load(
                client_root / "client.json",
                (client_root / "capability.key").read_bytes(),
            ),
        )
        request = client.prepare(
            "we.sync.peer-pull",
            {
                "limit": 128,
                "sync_request_id": str(uuid.uuid4()),
                "target_embodiment_id": self.ids[target],
            },
        )
        return runtime.service.handle(request)

    def apply(self, label: str) -> dict[str, Any]:
        return upgrade.apply_authority_update(
            source=self.roots[label],
            password=password(label),
            externally_quiesced=True,
        )

    def envelope(self, sender: str, target: str, **changes: Any) -> bytes:
        runtime = self.load(sender)
        context = runtime.peer_context
        assert context is not None
        now = clock()
        return seal_peer_payload(
            {"schema": "dm.scope.request/v1", "scope": "/we"},
            content_type="application/vnd.daimon.scope-request+json",
            sender_authority=context.authority,
            sender_origin=context.local_origin,
            recipient_target=changes.get("recipient", context.target(self.ids[target])),
            custody=context.custody,
            issued_at_ms=now + changes.get("shift", 0),
            expires_at_ms=now + changes.get("shift", 0) + changes.get("ttl", 30_000),
            correlation_id=str(uuid.uuid4()),
        )

    @staticmethod
    def post(port: int, raw: bytes) -> tuple[int, str | None, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.request(
                "POST",
                "/dm-peer/v1",
                body=raw,
                headers={"Content-Type": "application/vnd.daimon.peer+jcs"},
            )
            response = connection.getresponse()
            return (
                response.status,
                response.headers.get("Content-Type"),
                response.read(),
            )
        finally:
            connection.close()

    def test_healthy_body_behind_a_siblings_retirement_catches_up_and_pulls(
        self,
    ) -> None:
        own = self.load("beta").service
        event = own.ledger.append_local(
            kind="experience.observed",
            subject="written-while-away",
            payload={"text": "kept"},
            signer=own.signer,
            sensitivity="private",
            occurred_at_ms=clock(),
        )
        self.retire("gamma", known_by=("alpha",))
        before = self.bundle("beta")
        with self.serving("alpha") as (alpha, _port):
            lived = alpha.service.ledger.append_local(
                kind="experience.observed",
                subject="lived-by-alpha",
                payload={"text": "shared"},
                signer=alpha.service.signer,
                sensitivity="private",
                occurred_at_ms=clock(),
            )
            refused = self.pull("beta", "alpha")
            self.assertEqual(
                refused["error"],
                {"code": "authority_update_pending", "retryable": True},
            )
            self.assertEqual(self.bundle("beta"), before)
            self.assertEqual(pending_status(self.roots["beta"])["state"], "update")
            applied = self.apply("beta")
            self.assertEqual((applied["state"], applied["epochs"]), ("applied", 1))
            result = self.pull("beta", "alpha")
            self.assertIsNone(result.get("error"), result)
            self.assertGreaterEqual(result["result"]["events"], 1)
        after = self.bundle("beta")
        alpha_bundle = self.bundle("alpha")
        for field in ("manifest", "control_artifacts", "control_head", "credentials"):
            self.assertEqual(after[field], alpha_bundle[field])
        for field in ("local_origin", "capabilities", "runtime_id"):
            self.assertEqual(after[field], before[field])
        self.assertEqual(after["keystore"]["counter"], 2)
        self.assertEqual(
            [row["embodiment_id"] for row in after["peer_transport"]["targets"]],
            [
                row["embodiment_id"]
                for row in before["peer_transport"]["targets"]
                if row["embodiment_id"] != self.ids["gamma"]
            ],
        )
        ledger = self.load("beta").service.ledger
        self.assertEqual(ledger.event(event["event_id"]), event)
        self.assertEqual(ledger.event(lived["event_id"]), lived)
        self.assertFalse((self.roots["beta"] / PENDING_FILENAME).exists())
        self.assertEqual(self.apply("beta")["state"], "none")
        kept = [
            item.name
            for item in self.roots["beta"].parent.iterdir()
            if upgrade.AUTHORITY_UPDATE_PREFIX in item.name
        ]
        self.assertEqual(len(kept), 1)

    def test_several_missed_epochs_arrive_as_one_suffix(self) -> None:
        self.retire("gamma", known_by=("alpha",))
        first = self.bundle("alpha")
        self.assertEqual(
            verify_chain(chain_document(first, 0) or b"", first).state, "current"
        )
        self.retire("beta", known_by=("alpha",))
        raw = chain_document(self.bundle("alpha"), 0)
        assert raw is not None
        self.assertEqual(len(json.loads(raw)["history"]), 2)
        self.assertEqual(verify_chain(raw, self.bundle("beta")).state, "retired")
        self.assertEqual(verify_chain(raw, self.bundle("gamma")).state, "retired")
        self.assertEqual(
            verify_chain(chain_document(self.bundle("alpha"), 1) or b"", first).state,
            "update",
        )

    def test_retired_body_learns_it_and_the_chain_is_never_applied(self) -> None:
        self.retire("beta", known_by=("alpha",))
        own = self.load("beta").service
        event = own.ledger.append_local(
            kind="experience.observed",
            subject="written-after-retirement",
            payload={"text": "stays on this disk"},
            signer=own.signer,
            sensitivity="private",
            occurred_at_ms=clock(),
        )
        before = self.bundle("beta")
        with self.serving("alpha"):
            refused = self.pull("beta", "alpha")
        self.assertEqual(
            refused["error"], {"code": "embodiment_retired", "retryable": False}
        )
        self.assertEqual(pending_status(self.roots["beta"])["state"], "retired")
        self.assertEqual(self.apply("beta")["state"], "retired")
        self.assertEqual(self.bundle("beta"), before)
        self.assertEqual(pending_status(self.roots["beta"])["state"], "retired")
        self.assertEqual(
            self.load("beta").service.ledger.event(event["event_id"]), event
        )

    def test_only_a_proven_body_gets_the_chain(self) -> None:
        stale = self.envelope("beta", "alpha")
        to_gamma = self.envelope("beta", "gamma")
        early = self.envelope("beta", "alpha", shift=40_000)
        old = self.envelope("beta", "alpha", ttl=1)
        self.retire("gamma", known_by=("alpha",))
        value = json.loads(stale)

        def altered(**changes: Any) -> bytes:
            return canonical_bytes({**copy.deepcopy(value), **changes})

        signature = {**value["signature"], "value": "A" * 86}
        # The same earlier manifest, named by somebody who holds no body key.
        impostor = {**value["sender"], "embodiment_id": self.ids["gamma"]}
        with self.serving("alpha") as (_runtime, port):
            for name, raw in {
                "not an envelope": b"{}",
                "invalid signature": altered(signature=signature),
                "altered after signing": altered(correlation_id=str(uuid.uuid4())),
                "another sender": altered(sender=impostor),
                "unknown manifest": altered(manifest_hash="0" * 64),
                "another recipient": to_gamma,
                "expired": old,
                "issued in the future": early,
            }.items():
                with self.subTest(name):
                    self.assertEqual(self.post(port, raw), (400, None, b""))
            status, kind, body = self.post(port, stale)
            self.assertEqual((status, kind), (400, CHAIN_CONTENT_TYPE))
            self.assertEqual(verify_chain(body, self.bundle("beta")).state, "update")
            secrets = (
                EncryptedKeystore(self.roots["alpha"] / "custody.json")
                .open(lambda: bytearray(password("alpha")))
                .secrets
            )
            self.assertFalse([k for k, v in secrets.items() if v.hex() in str(body)])

    def test_a_sibling_with_the_same_manifest_gets_no_chain(self) -> None:
        self.retire("gamma", known_by=("alpha", "beta"))
        same = self.envelope("beta", "alpha")
        dispatcher = self.load("alpha").peer_dispatcher
        assert dispatcher is not None and dispatcher.authority_chain is not None
        self.assertIsNone(
            dispatcher.authority_chain.for_envelope(
                same, local_origin=dispatcher.local_origin, at_ms=clock()
            )
        )

    def test_a_body_ahead_of_its_sibling_gets_the_empty_refusal(self) -> None:
        with self.serving("alpha") as (_runtime, port):
            self.retire("gamma", known_by=("beta",))
            ahead = self.envelope("beta", "alpha")
            self.assertEqual(self.post(port, ahead), (400, None, b""))

    def test_unlinked_or_invalidly_signed_chain_changes_nothing(self) -> None:
        self.retire("gamma", known_by=("alpha",))
        good = json.loads(chain_document(self.bundle("alpha"), 0) or b"")
        before = upgrade._snapshot(self.roots["beta"])

        def mutated(change: Any) -> bytes:
            value = copy.deepcopy(good)
            change(value)
            return canonical_bytes(value)

        def forged(value: dict[str, Any]) -> None:
            signatures = value["history"][0]["successor"]["signatures"]
            signatures[0]["value"] = "A" * 86

        def unsigned(value: dict[str, Any]) -> None:
            value["history"][0]["successor"]["signatures"] = []

        def other_body(value: dict[str, Any]) -> None:
            for row in value["authority"]["manifest"]["embodiments"]:
                if row["embodiment_id"] == self.ids["beta"]:
                    row["status"] = "retired"

        cases = {
            "no link": mutated(lambda v: v.update(history=[])),
            "wrong start": mutated(
                lambda v: v["history"][0]["manifest"].update(revision=9)
            ),
            "forged signature": mutated(forged),
            "no signature": mutated(unsigned),
            "says retired without a signed retirement": mutated(other_body),
            "other control root": mutated(
                lambda v: v["authority"]["control_artifacts"].pop(0)
            ),
            "extra field": mutated(lambda v: v.update(note="x")),
            "not canonical": json.dumps(good).encode(),
            "not a document": b"[]",
        }
        for name, raw in cases.items():
            with (
                self.subTest(name),
                patch("daimon_matrix.peer_transport.chain_document", return_value=raw),
                self.serving("alpha"),
            ):
                refused = self.pull("beta", "alpha")
                self.assertEqual(
                    refused["error"],
                    {"code": "authority_chain_rejected", "retryable": False},
                )
                self.assertEqual(pending_status(self.roots["beta"])["state"], "none")
        after = upgrade._snapshot(self.roots["beta"])
        for name in ("runtime.json", "custody.json"):
            self.assertEqual(after[name], before[name])

    def test_a_retained_file_is_verified_again_and_a_bad_one_is_discarded(self) -> None:
        before = self.bundle("beta")
        path = self.roots["beta"] / PENDING_FILENAME
        path.write_bytes(b'{"schema":"dm.we.authority-chain/v1"}')
        path.chmod(0o600)
        self.assertEqual(pending_status(self.roots["beta"])["state"], "rejected")
        self.assertEqual(self.apply("beta")["state"], "rejected")
        self.assertFalse(path.exists())
        self.assertEqual(self.bundle("beta"), before)

    def test_an_enrollment_without_its_address_is_named_and_not_applied(self) -> None:
        self.retire("gamma", known_by=("alpha",))
        raw = chain_document(self.bundle("alpha"), 0)
        assert raw is not None
        bundle = self.bundle("beta")
        bundle["peer_transport"]["targets"] = []
        with self.assertRaises(AuthorityChainError) as raised:
            verify_chain(raw, bundle)
        self.assertEqual(raised.exception.code, "authority_update_needs_endpoint")

    def current(self, label: str) -> str:
        return authority_from_runtime_bundle(self.bundle(label)).manifest.digest

    def test_an_absent_body_learns_an_enrollment_and_confirms_it(self) -> None:
        self.enroll("epsilon", known_by=("alpha", "delta", "gamma"))
        enrolled = self.current("epsilon")
        with self.serving("alpha"):
            refused = self.pull("beta", "alpha")
            self.assertEqual(refused["error"]["code"], "authority_update_pending")
            self.assertEqual(self.apply("beta")["state"], "applied")
            self.assertIsNone(self.pull("beta", "alpha").get("error"))
        self.assertEqual(
            self.bundle("beta")["manifest"], self.bundle("alpha")["manifest"]
        )
        route = next(
            row
            for row in self.bundle("alpha")["peer_transport"]["targets"]
            if row["embodiment_id"] == self.ids["epsilon"]
        )
        self.assertIn(route, self.bundle("beta")["peer_transport"]["targets"])
        self.assertEqual(siblings_heard(self.roots["epsilon"], enrolled), {})
        with self.serving("epsilon"):
            self.assertIsNone(self.pull("beta", "epsilon").get("error"))
        self.assertEqual(
            set(siblings_heard(self.roots["epsilon"], enrolled)), {self.ids["beta"]}
        )
        # A later epoch still holds the enrollment; an earlier one never did.
        self.retire("gamma", known_by=("epsilon",))
        self.assertEqual(
            set(siblings_heard(self.roots["epsilon"], enrolled)), {self.ids["beta"]}
        )
        self.assertEqual(
            siblings_heard(self.roots["epsilon"], self.current("epsilon")), {}
        )
        with self.assertRaises(AuthorityChainError):
            siblings_heard(self.roots["epsilon"], "0" * 64)

    def test_a_request_under_the_earlier_manifest_confirms_nothing(self) -> None:
        self.enroll("epsilon", known_by=("alpha", "delta", "gamma"))
        # beta knows the address but not the enrollment.
        with self.serving("alpha") as (_runtime, port):
            refused = self.post(port, self.envelope("beta", "alpha"))
        self.assertEqual(refused[:2], (400, CHAIN_CONTENT_TYPE))
        self.assertEqual(siblings_heard(self.roots["alpha"], self.current("alpha")), {})

    def test_a_route_only_fills_a_missing_address(self) -> None:
        self.enroll("epsilon", known_by=("alpha",))
        good = json.loads(chain_document(self.bundle("alpha"), 0) or b"")
        self.assertEqual(
            [row["embodiment_id"] for row in good["routes"]], [self.ids["epsilon"]]
        )
        own = self.bundle("beta")["peer_transport"]["targets"]
        route = good["routes"][0]

        def offered(routes: Any) -> bytes:
            return canonical_bytes({**good, "routes": routes})

        moved = {**own[0], "endpoint": "http://127.0.0.1:9/dm-peer/v1"}
        stranger = {**route, "embodiment_id": "embodiment:nobody"}
        result = verify_chain(offered([moved, stranger, route]), self.bundle("beta"))
        assert result.candidate is not None
        self.assertEqual(
            result.candidate["peer_transport"]["targets"],
            sorted([*own, route], key=lambda row: row["embodiment_id"]),
        )
        unusable: dict[str, Any] = {
            "none": [],
            "not a list": {"x": 1},
            "not rows": ["x"],
            "no address": [{"embodiment_id": self.ids["epsilon"]}],
            "not an address": [{**route, "endpoint": "file:///etc/passwd"}],
            "extra field": [{**route, "note": "x"}],
            "the address of another body": [{**route, "endpoint": own[0]["endpoint"]}],
        }
        for name, routes in unusable.items():
            with (
                self.subTest(name),
                self.assertRaises(AuthorityChainError) as raised,
            ):
                verify_chain(offered(routes), self.bundle("beta"))
            self.assertEqual(
                raised.exception.code, "authority_update_needs_endpoint", name
            )

    def test_an_enrollment_with_a_signature_that_does_not_hold(self) -> None:
        self.enroll("epsilon", known_by=("alpha",))
        value = json.loads(chain_document(self.bundle("alpha"), 0) or b"")
        value["history"][0]["successor"]["signatures"][0]["value"] = "A" * 86
        with self.assertRaises(AuthorityChainError) as raised:
            verify_chain(canonical_bytes(value), self.bundle("beta"))
        self.assertEqual(raised.exception.code, "authority_chain_rejected")

    def pending_update(self) -> None:
        self.retire("gamma", known_by=("alpha",))
        with self.serving("alpha"):
            self.pull("beta", "alpha")

    def test_failure_before_the_exchange_changes_nothing_and_asks_once(self) -> None:
        self.pending_update()
        before = self.bundle("beta")
        with (
            patch.object(upgrade, "_exchange", side_effect=OSError("stop")),
            self.assertRaises(OSError),
        ):
            self.apply("beta")
        self.assertEqual(self.bundle("beta"), before)
        self.assertEqual(self.update_state(), "none")
        self.assertEqual(self.transactions(), [])
        self.assertEqual(self.apply("beta")["state"], "none")
        self.load("beta")

    def update_state(self) -> str:
        return str(upgrade.authority_update_status(self.roots["beta"])["state"])

    def transactions(self) -> list[Path]:
        return [
            item
            for item in self.roots["beta"].parent.iterdir()
            if upgrade.AUTHORITY_UPDATE_PREFIX in item.name
        ]

    def killed_before_the_exchange(self) -> None:
        self.killed_at("_exchange")
        self.assertEqual(self.update_state(), "update")

    def killed_at(self, step: str, when: Any = lambda *_: True) -> None:
        """The process dies as it reaches ``step``, with no cleanup of its own."""
        self.pending_update()
        real = getattr(upgrade, step)

        def die(*arguments: Any) -> Any:
            if when(*arguments):
                os._exit(9)
            return real(*arguments)

        child = os.fork()
        if child == 0:
            setattr(upgrade, step, die)
            try:
                self.apply("beta")
            finally:
                os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 9)
        self.assertEqual(len(self.transactions()), 1)

    def test_a_stop_while_the_ready_receipt_is_written_is_recovered(self) -> None:
        def created_empty(path: Path, _data: bytes) -> bool:
            if "ready" not in path.name:
                return False
            path.touch(mode=0o600)
            return True

        self.killed_at("_write_file", created_empty)
        (item,) = self.transactions()
        self.assertFalse((item / "ready.json").exists())
        self.assertEqual(len(list(item.glob(".ready-*"))), 1)
        self.assertEqual(self.update_state(), "update")
        self.assert_applied_once()

    def assert_applied_once(self) -> None:
        self.assertEqual(self.apply("beta")["state"], "applied")
        (kept,) = self.transactions()
        self.assertTrue((kept / "published.json").is_file())
        self.assertFalse((kept / "successor").exists())
        self.assertEqual(self.bundle("beta")["keystore"]["counter"], 2)
        self.assertEqual(self.update_state(), "none")
        self.assertEqual(self.apply("beta")["state"], "none")
        self.load("beta")

    def test_stop_before_the_exchange_leaves_no_copy_behind(self) -> None:
        self.killed_before_the_exchange()
        self.assert_applied_once()

    def test_the_body_may_serve_between_the_stop_and_the_next_application(self) -> None:
        self.killed_before_the_exchange()
        own = self.load("beta").service
        event = own.ledger.append_local(
            kind="experience.observed",
            subject="written-in-between",
            payload={"text": "kept"},
            signer=own.signer,
            sensitivity="private",
            occurred_at_ms=clock(),
        )
        self.assert_applied_once()
        ledger = self.load("beta").service.ledger
        self.assertEqual(ledger.event(event["event_id"]), event)

    def test_an_abandoned_staging_is_not_an_unacknowledged_update(self) -> None:
        self.killed_before_the_exchange()
        (self.roots["beta"] / PENDING_FILENAME).unlink()
        self.assertEqual(self.update_state(), "none")
        self.assertEqual(self.apply("beta")["state"], "none")
        self.assertEqual(self.transactions(), [])

    def test_ambiguous_evidence_is_kept(self) -> None:
        self.killed_before_the_exchange()
        (item,) = self.transactions()
        with (item / "successor/runtime.json").open("ab") as stream:
            stream.write(b" ")
        self.assertEqual(self.apply("beta")["state"], "applied")
        self.assertTrue((item / "ready.json").is_file())
        self.assertEqual(self.update_state(), "none")

    def chains(self, *retired: str) -> list[bytes]:
        """What alpha would deliver to beta after each retirement in turn."""
        result = []
        for label in retired:
            self.retire(label, known_by=("alpha",))
            raw = chain_document(self.bundle("alpha"), 0)
            assert raw is not None
            result.append(raw)
        return result

    def test_a_verified_retirement_survives_an_older_delivery(self) -> None:
        older, retirement = self.chains("gamma", "beta")
        root = self.roots["beta"]
        self.assertEqual(receive_chain(root, retirement), "embodiment_retired")
        self.assertEqual(receive_chain(root, older), "embodiment_retired")
        self.assertEqual(read_pending(root), retirement)
        self.assertEqual(self.update_state(), "retired")
        self.assertEqual(self.apply("beta")["state"], "retired")

    def test_a_later_retirement_replaces_a_retained_update(self) -> None:
        older, retirement = self.chains("gamma", "beta")
        root = self.roots["beta"]
        self.assertEqual(receive_chain(root, older), "authority_update_pending")
        self.assertEqual(receive_chain(root, retirement), "embodiment_retired")
        self.assertEqual(read_pending(root), retirement)

    def test_updates_keep_the_verified_extension_in_either_order(self) -> None:
        short, long = self.chains("gamma", "delta")
        root = self.roots["beta"]
        for order in ((short, long), (long, short), (long, long)):
            (root / PENDING_FILENAME).unlink(missing_ok=True)
            for raw in order:
                self.assertEqual(receive_chain(root, raw), "authority_update_pending")
            self.assertEqual(read_pending(root), long)
        self.assertEqual(self.apply("beta")["epochs"], 2)

    def test_a_chain_of_another_branch_does_not_replace_an_update(self) -> None:
        (first,) = self.chains("delta")
        # The holders' other, longer branch over the same start, known by gamma.
        self.retire("delta", known_by=("gamma",))
        self.retire("alpha", known_by=("gamma",))
        other = chain_document(self.bundle("gamma"), 0)
        assert other is not None
        self.assertEqual(len(json.loads(other)["history"]), 2)
        root = self.roots["beta"]
        receive_chain(root, first)
        self.assertEqual(receive_chain(root, other), "authority_update_pending")
        self.assertEqual(read_pending(root), first)

    def test_concurrent_deliveries_end_in_the_retirement(self) -> None:
        older, retirement = self.chains("gamma", "beta")
        root = self.roots["beta"]
        for _ in range(5):
            (root / PENDING_FILENAME).unlink(missing_ok=True)
            barrier = threading.Barrier(4)
            answers: dict[int, str] = {}

            def deliver(
                index: int,
                raw: bytes,
                barrier: threading.Barrier = barrier,
                answers: dict[int, str] = answers,
            ) -> None:
                barrier.wait()
                answers[index] = receive_chain(root, raw)

            threads = [
                threading.Thread(target=deliver, args=(index, raw))
                for index, raw in enumerate((older, retirement, older, older))
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(answers[1], "embodiment_retired")
            self.assertEqual(read_pending(root), retirement)
            self.assertEqual(self.update_state(), "retired")

    def test_stop_after_the_exchange_is_acknowledged_by_the_next_start(self) -> None:
        self.pending_update()
        real = upgrade._exchange

        def exchange_then_stop(source: Path, successor: Path) -> None:
            real(source, successor)
            os._exit(9)

        child = os.fork()
        if child == 0:
            upgrade._exchange = exchange_then_stop
            try:
                self.apply("beta")
            finally:
                os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 9)
        published = list(self.roots["beta"].parent.glob(".*/published.json"))
        self.assertEqual(published, [])
        self.assertEqual(
            upgrade.authority_update_status(self.roots["beta"])["state"],
            "unacknowledged",
        )
        self.assertEqual(self.apply("beta")["state"], "applied")
        published = list(self.roots["beta"].parent.glob(".*/published.json"))
        self.assertEqual(len(published), 1)
        self.assertTrue((published[0].parent / "checkpoint/runtime.json").is_file())
        self.assertEqual(self.bundle("beta")["keystore"]["counter"], 2)
        self.load("beta")
        self.assertEqual(self.apply("beta")["state"], "none")

    def test_cli_reports_and_applies_with_a_password_descriptor(self) -> None:
        import contextlib
        import io

        self.pending_update()
        source = str(self.roots["beta"])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(
                upgrade.main(["authority-update-status", "--source", source]), 0
            )
            self.assertEqual(
                upgrade.main(
                    [
                        "apply-authority-update",
                        "--source",
                        source,
                        "--password-fd",
                        str(fd(password("beta"))),
                        "--externally-quiesced",
                    ]
                ),
                0,
            )
        states = [
            json.loads(line)["state"] for line in output.getvalue().split("\n")[:2]
        ]
        self.assertEqual(states, ["update", "applied"])


if __name__ == "__main__":
    unittest.main()
