"""Membership group integration over the existing authenticated HTTP transport."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import unittest
import uuid
from contextlib import ExitStack, closing, contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from daimon_matrix.canonical import canonical_bytes
from daimon_matrix.communication import CommunicationStore
from daimon_matrix.daemon import create_messaging_http_server
from daimon_matrix.mandatory_echo import read_diagnostic
from daimon_matrix.messaging import GroupMessaging, MessagingTribePolicy
from daimon_matrix.native_egress import (
    VISIBILITY_SCHEMA_VERSION,
    MandatoryEgressController,
    NativeEgressError,
    synthetic_visibility,
)
from daimon_matrix.routes import (
    DirectHTTPProvider,
    OpaqueInbox,
    RouteAmbiguous,
    RouteError,
    TransportIngress,
    TransportReply,
)
from tests import test_dm051_sealed as sealing_fixtures


class DirectLaneTests(unittest.TestCase):
    def setUp(self):
        self.fixture = sealing_fixtures.TribeConversationLaneTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def prepare(self, **changes):
        f = self.fixture
        return f.sender_lane.prepare(
            text="explicit member direct",
            request_id=str(uuid.uuid4()),
            tribe_ref=f.tribe_ref,
            destination={"kind": "being", "being_ref": f.member.state.being_ref},
            **changes,
        )

    def test_direct_has_only_recipient_keys_and_author_retains_its_ledger_event(self):
        from daimon_matrix.tribe_conversation import TRIBE_DIRECT_SCHEMA

        f = self.fixture
        prepared = self.prepare()
        self.assertEqual(prepared["payload"]["schema"], TRIBE_DIRECT_SCHEMA)
        self.assertEqual(
            [row["being_ref"] for row in prepared["rows"]], [f.member.state.being_ref]
        )
        self.assertIsNotNone(f.founder_ledger.event(prepared["message"]["event_id"]))
        validated = f.receiver_lane.validate_intake(prepared["payload"])
        self.assertEqual(validated.message, prepared["message"])
        self.assertEqual(
            prepared["message"]["payload"]["body"]["destination"][
                "authority_manifest_hash"
            ],
            f.member.authority.manifest.digest,
        )

    def test_explicit_body_direct_receives_signed_receipt_without_author_semantic_copy(
        self,
    ):
        f = self.fixture
        result = f.sender_lane.converse(
            text="one selected body",
            request_id=str(uuid.uuid4()),
            tribe_ref=f.tribe_ref,
            destination={
                "kind": "body",
                "being_ref": f.member.state.being_ref,
                "embodiment_id": f.member.origin["embodiment_id"],
            },
            deliver=lambda _body, payload: f.receiver_lane.intake(payload),
        )
        self.assertEqual(len(result["deliveries"]), 1)
        self.assertEqual(result["deliveries"][0]["state"], "delivered")

    def test_receipt_authoring_preserves_storage_deadline_but_rejects_ledger_errors(
        self,
    ):
        from daimon_matrix.ledger import LedgerError, LedgerStorageBusy
        from daimon_matrix.tribe_conversation import TribeConversationError

        lane = self.fixture.receiver_lane
        validated = lane.validate_intake(self.prepare()["payload"])
        arguments = dict(
            membership_ref=validated.membership_ref, now=validated.validated_at_ms
        )
        with (
            patch.object(
                lane.ledger, "append_local_idempotent", side_effect=LedgerStorageBusy()
            ),
            self.assertRaises(LedgerStorageBusy),
        ):
            lane._author_receipt(validated.message, validated.resolution, **arguments)
        with (
            patch.object(
                lane.ledger,
                "append_local_idempotent",
                side_effect=LedgerError("invalid receipt"),
            ),
            self.assertRaisesRegex(
                TribeConversationError, "tribe_lane_receipt_rejected"
            ),
        ):
            lane._author_receipt(validated.message, validated.resolution, **arguments)

    def test_direct_cannot_be_relabelled_as_old_group_wire(self):
        from daimon_matrix.tribe_conversation import (
            TRIBE_CONVERSATION_SCHEMA,
            open_event,
        )

        prepared = self.prepare()
        prepared["payload"]["schema"] = TRIBE_CONVERSATION_SCHEMA
        with patch(
            "daimon_matrix.tribe_conversation.open_event", wraps=open_event
        ) as decrypted:
            with self.assertRaises(ValueError):
                self.fixture.receiver_lane.validate_intake(prepared["payload"])
            # The old complete-membership proof map must reject the omitted
            # author before touching recipient keys, not after decryption.
            decrypted.assert_not_called()

    def enroll_second_member_body(self, label="member"):
        import copy

        from daimon_matrix.authority_epochs import (
            RootHistoryAuthority,
            create_embodiment_enrollment,
        )
        from daimon_matrix.identity import (
            create_embodiment_credential,
            create_incarnation_authorization,
            x25519_public,
        )
        from daimon_matrix.synthetic_relationships import _seed, _transport
        from daimon_matrix.weave import BeingManifest, RootAuthority

        f = self.fixture
        old = f.journey.identities[label].authority
        roots = tuple(_seed(f"{label}:root:{index}") for index in range(3))
        signing = _seed(f"{label}-second:signing")
        origin = dict(
            body_ref=f"codex:synthetic:{label}-second",
            embodiment_id=f"embodiment:{label}-second",
            incarnation_id=f"incarnation:{label}-second:0",
            principal_id=f"{label}-second@loopback",
        )
        credential = create_embodiment_credential(
            old.state,
            roots,
            signing,
            x25519_public(_seed(f"{label}-second:encryption")),
            embodiment_id=origin["embodiment_id"],
            body_ref=origin["body_ref"],
            purposes=["dm.we", "messages"],
            valid_from_ms=0,
            valid_until_ms=2**53 - 1,
            transport_principals=[
                {
                    **_transport(f"{label}-second", origin["principal_id"]),
                    "scheme": "dm-peer-v1",
                }
            ],
        )
        incarnation = create_incarnation_authorization(
            credential,
            signing,
            incarnation_id=origin["incarnation_id"],
            incarnation_sequence=0,
            started_at_ms=0,
        )
        manifest = copy.deepcopy(old.manifest.value)
        manifest["revision"] += 1
        manifest["embodiments"].append(
            dict(
                body_ref=origin["body_ref"],
                embodiment_id=origin["embodiment_id"],
                incarnation_id=origin["incarnation_id"],
                status="active",
                embodiment_credential_id=credential["artifact_id"],
                incarnation_authorization_id=incarnation["artifact_id"],
            )
        )
        manifest["embodiments"].sort(
            key=lambda row: (row["embodiment_id"], row["incarnation_id"])
        )
        current = RootAuthority(
            BeingManifest.from_value(manifest),
            old.state,
            {**old.credentials, credential["artifact_id"]: credential},
            {**old.incarnations, incarnation["artifact_id"]: incarnation},
        )
        enrollment = create_embodiment_enrollment(
            old.manifest,
            current.manifest,
            root_seeds=roots,
            request_id=str(uuid.uuid4()),
            body_ref=origin["body_ref"],
            embodiment_id=origin["embodiment_id"],
            incarnation_id=origin["incarnation_id"],
            embodiment_credential_id=credential["artifact_id"],
            incarnation_authorization_id=incarnation["artifact_id"],
            principal_id=origin["principal_id"],
            issued_at_ms=f.now,
        )
        f.journey.authorities[old.state.being_ref] = RootHistoryAuthority(
            current, [old], [enrollment]
        )
        return current, origin

    def test_group_with_bodyless_active_member_retains_complete_membership_proofs(self):
        import copy

        from daimon_matrix.authority_epochs import (
            RootHistoryAuthority,
            create_embodiment_retirement,
        )
        from daimon_matrix.identity import create_revocation, verify_successor
        from daimon_matrix.synthetic_relationships import _seed
        from daimon_matrix.weave import BeingManifest, RootAuthority

        f = self.fixture
        # A sibling permits group preparation even when the other being has
        # retired its last body. Signed membership itself remains active.
        self.enroll_second_member_body("founder")
        old = f.member.authority
        roots = tuple(_seed(f"member:root:{index}") for index in range(3))
        control = create_revocation(
            old.state,
            roots,
            embodiment_id=f.member.origin["embodiment_id"],
            cutoff_incarnation_sequence=0,
            revocation_generation=1,
        )
        state = verify_successor(control, old.state)
        manifest = copy.deepcopy(old.manifest.value)
        manifest.update(control_head=state.head, revision=manifest["revision"] + 1)
        for row in manifest["embodiments"]:
            row["status"] = "retired"
        current = RootAuthority(
            BeingManifest.from_value(manifest), state, old.credentials, old.incarnations
        )
        transition = create_embodiment_retirement(
            old.manifest,
            current.manifest,
            revocations=[control],
            root_seeds=roots,
            issued_at_ms=f.now,
        )
        f.journey.authorities[old.state.being_ref] = RootHistoryAuthority(
            current, [old], [transition]
        )
        # Preserve the v1 sealing contract: a proof without any recipient body
        # rejects preparation, rather than emitting a frame its reader rejects.
        request_id = str(uuid.uuid4())
        with self.assertRaises(ValueError):
            f.sender_lane.prepare(
                text="bodyless member cannot be silently omitted",
                request_id=request_id,
                tribe_ref=f.tribe_ref,
            )
        self.assertIsNone(f.sender_lane.records.get("native", request_id))

    def test_retry_retains_original_root_audience_and_next_direct_selects_new_bodies(
        self,
    ):
        f = self.fixture
        arguments = dict(
            text="freeze before extra body",
            request_id=str(uuid.uuid4()),
            tribe_ref=f.tribe_ref,
            destination={"kind": "being", "being_ref": f.member.state.being_ref},
        )
        previous = f.sender_lane.prepare(**arguments)
        current, origin = self.enroll_second_member_body()
        f.now += 1
        retried = f.sender_lane.prepare(**arguments)
        self.assertEqual(retried, previous)
        self.assertEqual(
            f.receiver_lane.validate_intake(retried["payload"]).message,
            previous["message"],
        )
        next_message = f.sender_lane.prepare(
            **{**arguments, "request_id": str(uuid.uuid4())}
        )
        self.assertEqual(
            {row["embodiment_id"] for row in next_message["rows"]},
            {f.member.origin["embodiment_id"], origin["embodiment_id"]},
        )
        self.assertEqual(
            next_message["message"]["payload"]["body"]["destination"][
                "authority_manifest_hash"
            ],
            current.manifest.digest,
        )
        self.assertEqual(
            f.receiver_lane.validate_intake(next_message["payload"]).message,
            next_message["message"],
        )
        selected = f.sender_lane.prepare(
            **{
                **arguments,
                "request_id": str(uuid.uuid4()),
                "destination": {
                    "kind": "body",
                    "being_ref": f.member.state.being_ref,
                    "embodiment_id": origin["embodiment_id"],
                },
            }
        )
        self.assertEqual(
            [row["embodiment_id"] for row in selected["rows"]],
            [origin["embodiment_id"]],
        )


class GroupRuntimeTests(unittest.TestCase):
    def test_selected_thread_page_filters_before_limit_and_keeps_global_cursor(self):
        sender, receiver = self.groups
        selected, unrelated = str(uuid.uuid4()), str(uuid.uuid4())
        expected = []
        for thread in (unrelated, selected, unrelated, selected):
            result = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=thread,
                text="retained signed speech",
            )
            if thread == selected:
                expected.append(result["message_id"])
        first = receiver.page(after=0, limit=1, thread_id=selected)
        self.assertEqual([r["message"]["event_id"] for r in first], expected[:1])
        second = receiver.page(
            after=first[0]["inbox_sequence"], limit=1, thread_id=selected
        )
        self.assertEqual([r["message"]["event_id"] for r in second], expected[1:])
        self.assertGreater(second[0]["inbox_sequence"], first[0]["inbox_sequence"])
        self.assertEqual(
            receiver.page(
                after=second[0]["inbox_sequence"], limit=1, thread_id=selected
            ),
            [],
        )
        self.assertEqual(len(receiver.page(after=0, limit=100)), 4)

    def test_public_typed_coordination_reaches_signed_group_and_passive_queue(self):
        from types import SimpleNamespace

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from daimon_matrix.execution_instruction import Instruction
        from daimon_matrix.execution_store import ExecutionStore
        from daimon_matrix.mcp_server import _messaging_tool_params
        from daimon_matrix.service import HostedWeave, ServiceError
        from tests.test_execution_instruction import proof, request, verifier

        sender, receiver = self.groups
        now = self.fixture.now // 1000
        key = Ed25519PrivateKey.generate()
        store = ExecutionStore.create(
            Path(self.fixture.journey.root) / "execution.sqlite",
            verifier(key),
            clock=lambda: self.fixture.now / 1000,
        )
        store.enable_coordination_queue()
        instruction = Instruction.from_dict(
            request(
                store_id=store.store_id,
                being=receiver.lane.being_ref,
                embodiment=receiver.lane.local_embodiment_id,
                start=now,
                end=now + 60,
            )
        )
        store.approve(instruction, proof(key, "approve", instruction.to_dict()))
        ids = []
        for kind in ["tribe", "being", "episode"]:
            ids.append(kind)
            account = dict(
                schema="execution/funding-account/v1",
                store_id=store.store_id,
                principal="human:test",
                account_id=kind,
                kind=kind,
                subject=instruction.being if kind == "being" else kind,
                start=now,
                end=now + 60,
                unit="synthetic-free",
                max_calls=2,
                max_charge=0,
                max_active=1,
                max_bindings=1,
            )
            store.grant_budget(
                account, proof(key, "approve", account, f"account-{kind}")
            )
        funding = dict(
            schema="execution/instruction-funding/v1",
            store_id=store.store_id,
            principal="human:test",
            instruction_sha256=instruction.sha256,
            accounts=ids,
            route="synthetic",
            max_charge=0,
        )
        store.fund_instruction(
            instruction, funding, proof(key, "approve", funding, "funding")
        )
        thread = str(uuid.uuid4())
        policy = dict(
            schema="execution/episode-policy/v1",
            store_id=store.store_id,
            principal="human:test",
            account_id="episode",
            participants=[sender.lane.being_ref],
            instructions=[instruction.sha256],
            threads=[thread],
            max_requests=2,
            max_pending=1,
            max_input_bytes=65536,
        )
        store.configure_episode(policy, proof(key, "approve", policy, "policy"))
        metadata = dict(
            schema="execution/coordination-request/v1",
            account_id="episode",
            instruction_sha256=instruction.sha256,
            kind="work",
        )

        def service(group):
            context = SimpleNamespace(
                client_channels={"test": frozenset({"tribe"})},
                deliveries={"tribe": group},
                channels={"tribe": group},
            )
            return SimpleNamespace(
                _messaging_context=lambda: context,
                _messaging_guard=lambda *args: lambda: None,
            )

        arguments = dict(
            channel_id="tribe",
            send_id=str(uuid.uuid4()),
            thread_id=thread,
            text="explicit finite work request",
            coordination=metadata,
        )
        _, params, _ = _messaging_tool_params("messaging_send", arguments)
        first = HostedWeave._messaging_send(service(sender), params, client_id="test")
        for server in [*self.servers, self.servers[0]]:
            server._threads.join()
        first = sender.inspect(client_id="test", send_id=arguments["send_id"])
        self.assertTrue(first["semantic"]["terminal"])
        message = receiver.message(first["message_id"])
        self.assertEqual(message["payload"]["body"]["coordination"], metadata)
        self.assertEqual(len(message["payload"]["body"]["audience"]), len(self.groups))
        work = store.enqueue_coordination(first["message_id"], receiver.message)
        self.assertIsNotNone(work)
        self.assertEqual(store.coordination_work(work)["state"], "queued")
        self.assertEqual(store.funding_status("episode")["calls"], 0)
        retry = HostedWeave._messaging_send(service(sender), params, client_id="test")
        self.assertEqual(retry["message_id"], first["message_id"])
        changed = params | {"coordination": metadata | {"account_id": "other-root"}}
        with self.assertRaises(ServiceError):
            HostedWeave._messaging_send(service(sender), changed, client_id="test")
        self.assertEqual(len(receiver.page(after=0, limit=100)), 1)
        reply = dict(
            channel_id="tribe",
            received_channel_id="tribe",
            send_id=str(uuid.uuid4()),
            message_id=first["message_id"],
            text="technical retained result",
            coordination=metadata | {"kind": "result"},
        )
        _, reply_params, _ = _messaging_tool_params("messaging_reply", reply)
        result = HostedWeave._messaging_reply(
            service(receiver), reply_params, client_id="test"
        )
        for server in [*self.servers, self.servers[0]]:
            server._threads.join()
        received = sender.message(result["message_id"])
        self.assertEqual(received["payload"]["body"]["coordination"]["kind"], "result")
        self.assertEqual(
            received["payload"]["body"]["response_context"]["message_id"],
            first["message_id"],
        )
        self.assertIsNone(
            store.enqueue_coordination(result["message_id"], sender.message)
        )
        self.assertEqual(store.funding_status("episode")["calls"], 0)

    def test_first_authoring_horizon_preserves_completed_native_send(self):
        from daimon_matrix.ledger import LedgerAuthoringExpired

        sender, receiver = self.groups
        sender.ledger.clock = sender.lane.clock
        args = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="bounded original speech",
            destination={"kind": "being", "being_ref": receiver.lane.being_ref},
            effect_not_after_ms=self.fixture.now + 10,
        )
        original = self.send_and_settle(sender, **args)
        self.fixture.now += 11
        retry = self.send_and_settle(sender, **args)
        self.assertEqual(retry["message_id"], original["message_id"])
        with self.assertRaises(ValueError):
            sender.send(**{**args, "effect_not_after_ms": self.fixture.now + 10})
        with self.assertRaises(LedgerAuthoringExpired):
            sender.send(**{**args, "send_id": str(uuid.uuid4())})

    def _readable_echo(self):
        from daimon_matrix.telegram_mirror import READABLE_REPRESENTATION

        sender, receiver = self.groups
        sender.egress._policy["representation"] = READABLE_REPRESENTATION
        receiver.egress._policy["representation"] = READABLE_REPRESENTATION
        import json

        send_echo = sender.egress._transport.send

        def formatted_echo(request):
            response = json.loads(send_echo(request))
            if "entities" in request:
                response["result"]["entities"] = request["entities"]
            return json.dumps(response).encode()

        sender.egress._transport.send = formatted_echo

    def _expired_unattempted(self, *, group=False):
        sender, receiver = self.groups
        self._readable_echo()
        args = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="retain this exact directed handoff",
            destination={"kind": "being", "being_ref": receiver.lane.being_ref},
        )
        sender.direct_reader_ready = lambda row: False
        if group:
            args.pop("destination")
            providers = sender.providers
            sender.providers = {}
            try:
                original = sender.send(**args)
            finally:
                sender.providers = providers
        else:
            original = sender.send(**args)
        self.fixture.now += sender.policy.max_ttl_ms + 1
        sender.direct_reader_ready = lambda row: True
        return args, original

    def test_publication_only_failure_can_recover_the_same_expired_original(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from tests.test_mandatory_echo_integration import (
            MandatoryEchoIntegrationTests,
            SignedVisibilityInstallationTests,
        )

        sender, receiver = self.groups
        self._readable_echo()
        sender.direct_reader_ready = lambda _row: True
        owner = MandatoryEchoIntegrationTests()
        owner.controller = sender.egress
        owner.owner_key = Ed25519PrivateKey.generate()
        owner.owner_identity = SignedVisibilityInstallationTests._identity(
            "dm:being:owner", "owner-runtime"
        )
        # Same explicit owner composition as the retry integration fixture;
        # verification and the actual signed retry implementation stay real.
        sender.egress._installation_digest = "1" * 64
        sender.egress._owner_actor = "dm:being:owner"
        sender.egress._verify_owner_binding = owner._verify_owner
        for directed in (False, True):
            with self.subTest(directed=directed):
                args = dict(
                    client_id="test",
                    send_id=str(uuid.uuid4()),
                    thread_id=str(uuid.uuid4()),
                    text="repair publication, then carry this original exactly once",
                )
                if directed:
                    args["destination"] = {
                        "kind": "being",
                        "being_ref": receiver.lane.being_ref,
                    }
                with patch.object(
                    sender.egress._transport, "send", side_effect=TimeoutError
                ):
                    original = sender.send(**args)
                self.assertEqual(original["visibility"]["echo_state"], "ambiguous")
                self.fixture.now += sender.policy.max_ttl_ms + 1
                owner.now = self.fixture.now
                binding = sender.egress.binding("tribe-carriers", args["send_id"])
                authorization = owner._signed_retry(
                    binding, authorization_id=str(uuid.uuid4())
                )
                sender.egress.retry_ambiguous(binding, authorization)
                posted = len(sender.egress._transport.requests)
                recovery_id = str(uuid.uuid4())
                sender.recover(
                    client_id="test",
                    original_send_id=args["send_id"],
                    recovery_id=recovery_id,
                )
                recovered = self.recovered_copy(
                    sender, receiver, args["send_id"], original["message_id"]
                )
                self.assertEqual(recovered["message_id"], original["message_id"])
                self.assertEqual(recovered["thread_id"], original["thread_id"])
                self.assertEqual(recovered["audience"], original["audience"])
                self.assertTrue(recovered["semantic"]["terminal"])
                self.assertEqual(len(sender.egress._transport.requests), posted)
                sender.recover(
                    client_id="test",
                    original_send_id=args["send_id"],
                    recovery_id=recovery_id,
                )
                rows = receiver.page(after=0, limit=10, thread_id=args["thread_id"])
                self.assertEqual(
                    [row["message"]["event_id"] for row in rows],
                    [original["message_id"]],
                )

    def recovered_copy(self, sender, receiver, send_id, message_id):
        # A callback may already have accepted its socket but not yet started
        # the handler thread. Wait for the actual retained result and copy.
        deadline = time.monotonic() + 5
        while True:
            recovered = sender.inspect(client_id="test", send_id=send_id)
            if recovered["semantic"]["terminal"] and any(
                row["message"]["event_id"] == message_id
                for row in receiver.page(after=0, limit=100)
            ):
                return recovered
            if time.monotonic() >= deadline:
                self.fail(
                    "recovery did not retain its terminal result and receiving copy"
                )
            time.sleep(0.01)

    def test_explicit_recovery_delivers_original_once_with_new_bounded_authorization(
        self,
    ):
        sender, receiver = self.groups
        args, original = self._expired_unattempted()
        before_echo = len(sender.egress._transport.requests)
        recovery_id = str(uuid.uuid4())
        sender.recover(
            client_id="test", original_send_id=args["send_id"], recovery_id=recovery_id
        )
        recovered = self.recovered_copy(
            sender, receiver, args["send_id"], original["message_id"]
        )
        self.assertEqual(recovered["message_id"], original["message_id"])
        self.assertEqual(recovered["thread_id"], original["thread_id"])
        self.assertEqual(recovered["audience"], original["audience"])
        self.assertTrue(recovered["semantic"]["terminal"])
        self.assertEqual(len(sender.egress._transport.requests), before_echo)
        items = receiver.page(after=0, limit=100)
        self.assertEqual(
            [x["message"]["event_id"] for x in items], [original["message_id"]]
        )
        native = sender.records.get("native", recovery_id)
        replay = sender.recover(
            client_id="test", original_send_id=args["send_id"], recovery_id=recovery_id
        )
        self.assertEqual(replay["semantic"], recovered["semantic"])
        self.assertEqual(sender.records.get("native", recovery_id), native)
        self.assertEqual(len(receiver.page(after=0, limit=100)), 1)
        self.assertEqual(len(sender.egress._transport.requests), before_echo)

    def portable_publishers(self, representation="compact-text/v1"):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from tests.test_portable_visibility import JournalPublisher, encoded

        publishers = []
        for index, group in enumerate(self.groups):
            key = Ed25519PrivateKey.from_private_bytes(bytes([index + 1]) * 32)
            publisher = JournalPublisher(
                Path(self.fixture.journey.root) / f"portable-{index}.sqlite", key
            )
            group.egress._transport = publisher
            group.egress._policy = dict(
                schema="daimon-visibility-policy/v3",
                generation=1,
                origin="fixture",
                representation=representation,
                acceptance_digest="a" * 64,
                proof_key_id="fixture",
                publication=dict(
                    kind="conversation-journal/v1",
                    surface_ref=f"fixture:{index}",
                    audience=["human:fixture"],
                    receipt_key=encoded(key.public_key().public_bytes_raw()),
                ),
            )
            publishers.append(publisher)
        return publishers

    def test_portable_readable_successor_recovers_plain_original_without_new_speech(
        self,
    ):
        sender, receiver = self.groups
        publishers = self.portable_publishers("plain-json/v2")
        sender.direct_reader_ready = lambda _: False
        args = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="keep this exact original",
            destination={"kind": "being", "being_ref": receiver.lane.being_ref},
        )
        original = sender.send(**args)
        self.assertEqual(original["visibility"]["echo_state"], "confirmed")
        before = publishers[0].calls
        native = sender.records.get("native", args["send_id"])
        self.fixture.now += sender.policy.max_ttl_ms + 1
        for group in self.groups:
            group.egress._policy = {
                **group.egress._policy,
                "generation": 2,
                "representation": "compact-text/v1",
            }
        sender.direct_reader_ready = lambda _: True
        from daimon_matrix.local_api import create_capability, create_request
        from daimon_matrix.service import HostedWeave, MessagingServiceContext

        capability = create_capability(
            b"c" * 32,
            client_id="test",
            methods=["messaging.send"],
            not_before_ms=self.fixture.now,
            not_after_ms=self.fixture.now + 1_000_000,
        )
        hosted = HostedWeave(
            ledger=sender.lane.ledger,
            signer=sender.lane.signer,
            capabilities={capability.capability_id: capability},
            clock=sender.lane.clock,
            runtime_id="dm:runtime:v1:" + "s" * 43,
            runtime_label="portable-recovery",
            messaging=MessagingServiceContext(
                channels={"tribe": sender},
                deliveries={"tribe": sender},
                client_channels={"test": frozenset({"tribe"})},
            ),
        )
        recovery_id = str(uuid.uuid4())
        request = create_request(
            capability,
            request_id=recovery_id,
            issued_at_ms=self.fixture.now,
            method="messaging.send",
            params=dict(
                schema="dm.tribe.recovery-request/v1",
                channel_id="tribe",
                original_send_id=args["send_id"],
                recovery_id=recovery_id,
            ),
        )
        self.assertTrue(hosted.handle(request)["ok"])
        for server in [*self.servers, self.servers[0]]:
            server._threads.join()
        retained = sender.inspect(client_id="test", send_id=args["send_id"])
        self.assertTrue(retained["semantic"]["terminal"])
        self.assertEqual(retained["message_id"], original["message_id"])
        self.assertEqual(sender.records.get("native", args["send_id"]), native)
        self.assertEqual(publishers[0].calls, before)
        rows = receiver.page(after=0, limit=10, thread_id=args["thread_id"])
        self.assertEqual(
            [r["message"]["event_id"] for r in rows], [original["message_id"]]
        )
        replay = hosted.handle(request)
        self.assertTrue(replay["ok"])
        self.assertEqual(replay["result"]["message_id"], original["message_id"])
        self.assertEqual(publishers[0].calls, before)

    def test_expired_partial_publication_completes_original_and_delivers_once(self):
        sender, receiver = self.groups
        publishers = self.portable_publishers()
        publisher = publishers[0]
        retained = []
        publish = publisher.send

        def lose(request):
            retained.append(publish(request))
            raise TimeoutError("committed first part; lost native receipt")

        args = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="Original protocol " + "a" * 4500 + "😀" * 16,
            destination={"kind": "being", "being_ref": receiver.lane.being_ref},
        )
        with patch.object(publisher, "send", side_effect=lose):
            original = sender.send(**args)
        self.assertEqual(original["visibility"]["echo_state"], "ambiguous")
        self.assertEqual(publisher.calls, 1)
        self.assertGreater(original["visibility"]["part_count"], 1)
        native = sender.records.get("native", args["send_id"])
        self.fixture.now += sender.policy.max_ttl_ms + 1
        sender.direct_reader_ready = lambda _: True
        recovery_id = str(uuid.uuid4())
        completions = []

        def complete(request, control):
            completions.append((request, control))
            self.assertNotEqual(
                request["publication_id"], json.loads(retained[0])["publication_id"]
            )
            return publish(request)

        with (
            patch.object(
                publisher, "inspect_publication", return_value=retained[0], create=True
            ),
            patch.object(publisher, "prepare_publication_completion", create=True),
            patch.object(
                publisher, "complete_publication", side_effect=complete, create=True
            ),
        ):
            sender.recover(
                client_id="test",
                original_send_id=args["send_id"],
                recovery_id=recovery_id,
            )
            for server in [*self.servers, self.servers[0]]:
                server._threads.join()
            current = sender.inspect(client_id="test", send_id=args["send_id"])
            self.assertTrue(
                current["semantic"]["terminal"], json.dumps(current, sort_keys=True)
            )
            self.assertEqual(current["message_id"], original["message_id"])
            self.assertEqual(current["thread_id"], original["thread_id"])
            self.assertEqual(sender.records.get("native", args["send_id"]), native)
            self.assertEqual(
                len(receiver.page(after=0, limit=10, thread_id=args["thread_id"])), 1
            )
            count = publisher.calls
            sender.recover(
                client_id="test",
                original_send_id=args["send_id"],
                recovery_id=recovery_id,
            )
            self.assertEqual(publisher.calls, count)
        self.assertEqual(len(completions), original["visibility"]["part_count"] - 1)
        intent = sender.records.get("recovery-intent", recovery_id)
        self.assertLessEqual(intent["expires_at_ms"] - intent["issued_at_ms"], 60000)
        self.assertTrue(
            all(c["expires_at_ms"] == intent["expires_at_ms"] for _, c in completions)
        )

    def test_group_recovery_preserves_author_retention_and_whole_frozen_audience(self):
        sender, receiver = self.groups
        args, original = self._expired_unattempted(group=True)
        rid = str(uuid.uuid4())
        sender.recover(
            client_id="test", original_send_id=args["send_id"], recovery_id=rid
        )
        for server in [*self.servers, self.servers[0]]:
            server._threads.join()
        result = sender.inspect(client_id="test", send_id=args["send_id"])
        self.assertEqual(result["message_id"], original["message_id"])
        self.assertEqual(result["audience"], original["audience"])
        self.assertNotIn("destination", result)
        self.assertTrue(result["semantic"]["terminal"])
        self.assertEqual(
            [x["message"]["event_id"] for x in receiver.page(after=0, limit=10)],
            [original["message_id"]],
        )
        sender.egress.validate_registered_catalogs()

    def test_recovery_refuses_a_prepared_transport_even_when_no_release_completed(self):
        sender, _receiver = self.groups
        args, _original = self._expired_unattempted()
        row = sender.records.get("send", args["send_id"])["rows"][0]
        request_id = str(
            uuid.uuid5(
                uuid.UUID(args["send_id"]),
                f"tribe-transport/v1:{row['being_ref']}:{row['embodiment_id']}",
            )
        )
        sender.records.reserve(
            "transport", request_id, {"synthetic": True}, lambda: {"request": ""}
        )
        with self.assertRaisesRegex(
            ValueError, "tribe_recovery_original_attempt_uncertain"
        ):
            sender.recover(
                client_id="test",
                original_send_id=args["send_id"],
                recovery_id=str(uuid.uuid4()),
            )
        self.assertIsNone(sender.records.get("recovery-selection", args["send_id"]))

    def test_recovery_expiry_returns_retained_outcome_without_another_carrier(self):
        sender, receiver = self.groups
        args, original = self._expired_unattempted()
        sender.direct_reader_ready = lambda row: False
        recovery_id = str(uuid.uuid4())
        first = sender.recover(
            client_id="test", original_send_id=args["send_id"], recovery_id=recovery_id
        )
        native = sender.records.get("native", recovery_id)
        self.fixture.now = first["recovery"]["expires_at_ms"]
        with (
            patch.object(
                sender.lane, "prepare_recovery", side_effect=AssertionError("renewal")
            ),
            patch.object(sender, "_fanout", side_effect=AssertionError("replay")),
        ):
            retained = sender.recover(
                client_id="test",
                original_send_id=args["send_id"],
                recovery_id=recovery_id,
            )
        self.assertEqual(retained["message_id"], original["message_id"])
        self.assertTrue(retained["recovery"]["expired"])
        self.assertTrue(
            all(row["state"] == "expired" for row in retained["recovery"]["transport"])
        )
        self.assertEqual(sender.records.get("native", recovery_id), native)
        self.assertEqual(receiver.page(after=0, limit=10), [])

    def test_receiver_verifies_signed_recovery_and_new_time_bound(self):
        import copy

        from daimon_matrix.canonical import unb64url
        from daimon_matrix.sealed import _parse

        sender, receiver = self.groups
        args, _original = self._expired_unattempted()
        sender.direct_reader_ready = lambda row: False
        rid = str(uuid.uuid4())
        result = sender.recover(
            client_id="test", original_send_id=args["send_id"], recovery_id=rid
        )
        payload = _parse(unb64url(sender.records.get("native", rid)["native"]))
        receiver.lane.validate_intake(payload)
        for change in (
            {"message_hash": "f" * 64},
            {"expires_at_ms": result["recovery"]["expires_at_ms"] + 1},
            {"directed": False},
        ):
            invalid = copy.deepcopy(payload)
            invalid["recovery"]["payload"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                receiver.lane.validate_intake(invalid)
        self.fixture.now = result["recovery"]["expires_at_ms"]
        with self.assertRaises(ValueError):
            receiver.lane.validate_intake(payload)
        self.assertEqual(receiver.page(after=0, limit=10), [])

    def test_missing_recovery_record_after_admission_blocks_actual_write(self):
        sender, receiver = self.groups
        args, _original = self._expired_unattempted()
        recovery_id = str(uuid.uuid4())
        get, prepare, release = (
            sender.records.get,
            sender.egress.prepare_visibility,
            sender.egress.release_bounded,
        )
        missing, writes = [False], []

        def get_record(kind, record_id, **keywords):
            if missing[0] and kind == "recovery" and record_id == recovery_id:
                return None
            return get(kind, record_id, **keywords)

        def disappear_after_admission(binding):
            value = prepare(binding)
            missing[0] = True
            return value

        def physical_release(binding, raw, write, **keywords):
            def observed_write(*args, **kwargs):
                writes.append(True)
                return write(*args, **kwargs)

            return release(binding, raw, observed_write, **keywords)

        with (
            patch.object(sender.records, "get", side_effect=get_record),
            patch.object(
                sender.egress,
                "prepare_visibility",
                side_effect=disappear_after_admission,
            ),
            patch.object(
                sender.egress, "release_bounded", side_effect=physical_release
            ) as bounded,
        ):
            result = sender.recover(
                client_id="test",
                original_send_id=args["send_id"],
                recovery_id=recovery_id,
            )
        self.assertGreater(bounded.call_count, 0)
        self.assertEqual(writes, [])
        self.assertEqual(receiver.page(after=0, limit=10), [])
        self.assertFalse(result["semantic"]["terminal"])
        self.assertEqual(result["recovery"]["reason_code"], "recovery_record_missing")
        self.assertIsNotNone(sender.records.get("native", recovery_id))

    def test_recovery_rechecks_parent_publication_at_physical_release(self):
        sender, receiver = self.groups
        args, original = self._expired_unattempted()
        inspect = sender.egress.inspect_retained
        prepare = sender.egress.prepare_visibility
        invalidated = [False]

        def inspect_parent(binding):
            result = inspect(binding)
            if binding.operation_id == args["send_id"] and invalidated[0]:
                return {**result, "echo_state": "unconfirmed"}
            return result

        def invalidate_after_admission(binding):
            result = prepare(binding)
            invalidated[0] = True
            return result

        release = sender.egress.release_bounded
        with (
            patch.object(sender.egress, "inspect_retained", side_effect=inspect_parent),
            patch.object(
                sender.egress,
                "prepare_visibility",
                side_effect=invalidate_after_admission,
            ),
            patch.object(sender.egress, "release_bounded", wraps=release) as bounded,
        ):
            result = sender.recover(
                client_id="test",
                original_send_id=args["send_id"],
                recovery_id=str(uuid.uuid4()),
            )
        self.assertGreater(bounded.call_count, 0)
        self.assertFalse(result["semantic"]["terminal"])
        self.assertEqual(receiver.page(after=0, limit=100), [])
        self.assertEqual(result["message_id"], original["message_id"])

    def test_local_busy_database_keeps_safe_cause_without_peer_effect_or_replay(self):
        sender, receiver = self.groups
        original_release = sender.egress.release_bounded
        request = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="a local storage refusal is not a transport rejection",
        )

        def busy_release(*args, **kwargs):
            with closing(sqlite3.connect(sender.records.path)) as blocker:
                blocker.execute("BEGIN EXCLUSIVE")
                try:
                    return original_release(*args, **kwargs)
                finally:
                    blocker.rollback()

        with patch.object(sender.egress, "release_bounded", side_effect=busy_release):
            result = sender.send(**request)
        remote = next(x for x in result["transport"] if x["state"] != "author-retained")
        self.assertEqual(remote["state"], "pending")
        self.assertEqual(remote["last_failure"]["code"], "route_egress_storage_busy")
        self.assertEqual(receiver.page(after=0, limit=10), [])
        self.assertFalse(result["semantic"]["terminal"])
        self.fixture.now += 60_000
        with patch.object(
            sender.egress, "release_bounded", side_effect=AssertionError("replay")
        ):
            retained = sender.inspect(client_id="test", send_id=request["send_id"])
        self.assertEqual(retained["message_id"], result["message_id"])
        remote = next(
            x for x in retained["transport"] if x["state"] != "author-retained"
        )
        self.assertEqual(remote["last_failure"]["code"], "route_egress_storage_busy")

    def test_local_egress_diagnostics_disclose_only_allowlisted_codes(self):
        sender, receiver = self.groups
        for cause, expected in (
            ("egress_operation_ambiguous", "route_egress_operation_ambiguous"),
            ("echo_state_invalid", "route_echo_state_invalid"),
            ("arbitrary-private-error-text", "route_egress_blocked"),
        ):
            with self.subTest(cause=cause):
                with patch.object(
                    sender.egress,
                    "release_bounded",
                    side_effect=NativeEgressError(cause),
                ):
                    result = sender.send(
                        client_id="test",
                        send_id=str(uuid.uuid4()),
                        thread_id=str(uuid.uuid4()),
                        text="retain bounded local diagnostics",
                    )
                remote = next(
                    x for x in result["transport"] if x["state"] != "author-retained"
                )
                self.assertEqual(remote["last_failure"]["code"], expected)
                self.assertEqual(receiver.page(after=0, limit=10), [])
                self.assertNotIn("arbitrary-private-error-text", str(result))

    def test_corrupt_diagnostic_sidecar_preserves_delivery_and_verified_visibility(
        self,
    ):
        sender, receiver = self.groups
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        request = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="an optional diagnostic cannot hide retained delivery evidence",
        )
        with patch.object(
            provider, "send_prepared", side_effect=RouteAmbiguous("route_timeout")
        ):
            original = sender.send(**request)
        sidecar = sender.records.path.with_name(
            sender.records.path.name + ".transport-diagnostics.sqlite"
        )
        sidecar.write_bytes(b"invalid synthetic SQLite diagnostic")
        with (
            patch.object(
                provider, "send_prepared", side_effect=AssertionError("retry")
            ),
            patch.object(
                sender.egress,
                "prepare_visibility",
                side_effect=AssertionError("visibility replay"),
            ),
        ):
            retained = sender.inspect(client_id="test", send_id=request["send_id"])
        remote = next(
            row for row in retained["transport"] if row["state"] != "author-retained"
        )
        self.assertEqual(retained["message_id"], original["message_id"])
        self.assertEqual(remote["state"], "pending")
        self.assertNotIn("last_failure", remote)
        self.assertFalse(retained["semantic"]["terminal"])
        self.assertEqual(retained["visibility"]["echo_state"], "confirmed")
        self.assertIsNone(retained["visibility"]["echo_last_failure"])

    def test_group_route_failure_remains_inspectable_after_expiry_without_retry(self):
        sender, receiver = self.groups
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        arguments = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="retain the safe cause of an uncertain group copy",
        )
        with patch.object(
            provider, "send_prepared", side_effect=RouteAmbiguous("route_timeout")
        ) as dispatch:
            first = sender.send(**arguments)
            self.assertEqual(dispatch.call_count, 3)
            self.assertTrue(
                all(
                    call.args == dispatch.call_args.args
                    for call in dispatch.call_args_list
                )
            )
        remote = next(x for x in first["transport"] if x["state"] != "author-retained")
        self.assertEqual(remote["state"], "pending")
        self.assertEqual(remote["last_failure"]["code"], "route_timeout")
        observed = remote["last_failure"]["observed_at_ms"]
        self.fixture.now += 60_000
        with patch.object(
            provider, "send_prepared", side_effect=AssertionError("retry")
        ):
            retained = sender.inspect(client_id="test", send_id=arguments["send_id"])
        remote = next(
            x for x in retained["transport"] if x["state"] != "author-retained"
        )
        self.assertEqual(remote["last_failure"]["observed_at_ms"], observed)
        self.assertEqual(receiver.page(after=0, limit=10), [])
        self.assertFalse(retained["semantic"]["terminal"])

    def test_group_exact_retry_success_supersedes_safe_failure_without_reauthoring(
        self,
    ):
        sender, receiver = self.groups
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        arguments = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="the exact retry can prove the original group copy",
        )
        with patch.object(
            provider, "send_prepared", side_effect=RouteAmbiguous("route_timeout")
        ):
            first = sender.send(**arguments)
        recovered = self.send_and_settle(sender, **arguments)
        self.assertEqual(recovered["message_id"], first["message_id"])
        self.assertTrue(recovered["semantic"]["terminal"])
        remote = next(
            x for x in recovered["transport"] if x["state"] != "author-retained"
        )
        self.assertNotIn("last_failure", remote)
        request_id = str(
            uuid.uuid5(
                uuid.UUID(arguments["send_id"]),
                f"tribe-transport/v1:{receiver.lane.being_ref}:{receiver.lane.local_embodiment_id}",
            )
        )
        self.assertEqual(
            read_diagnostic(sender.records.path, "route", request_id)["code"],
            "route_timeout",
        )
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)

    def test_group_diagnostics_never_include_arbitrary_route_error_text(self):
        sender, receiver = self.groups
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        private = "arbitrary-peer-text-with-private-details"
        with patch.object(
            provider, "send_prepared", side_effect=RouteAmbiguous(private)
        ):
            result = sender.send(
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="only closed diagnostic codes",
            )
        remote = next(x for x in result["transport"] if x["state"] != "author-retained")
        self.assertEqual(remote["last_failure"]["code"], "outcome-unknown")
        self.assertNotIn(private, str(result))

    def test_group_unavailable_diagnostics_preserve_uncertain_transport_outcome(self):
        sender, receiver = self.groups
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        for observer in ("write_diagnostic", "read_diagnostic"):
            with (
                self.subTest(observer=observer),
                patch.object(
                    provider,
                    "send_prepared",
                    side_effect=RouteAmbiguous("route_timeout"),
                ),
                patch(
                    "daimon_matrix.messaging." + observer,
                    side_effect=OSError("synthetic observer unavailable"),
                ),
            ):
                result = sender.send(
                    client_id="test",
                    send_id=str(uuid.uuid4()),
                    thread_id=str(uuid.uuid4()),
                    text="diagnostics are not delivery proof",
                )
            remote = next(
                x for x in result["transport"] if x["state"] != "author-retained"
            )
            self.assertEqual(remote["state"], "pending")
            self.assertEqual(remote["attempt_state"], "unconfirmed")
            self.assertNotIn("last_failure", remote)
            self.assertFalse(result["semantic"]["terminal"])
        self.assertEqual(receiver.page(after=0, limit=10), [])

    def test_delivery_inspection_does_not_claim_or_retry_an_unconfirmed_echo(self):
        sender, _receiver = self.groups
        for boundary in ("carrier", "echo"):
            with self.subTest(boundary=boundary):
                request = dict(
                    client_id="test",
                    send_id=str(uuid.uuid4()),
                    thread_id=str(uuid.uuid4()),
                    text="technical visibility observation",
                )
                target, method = (
                    (sender.records, "admit")
                    if boundary == "carrier"
                    else (sender.egress, "prepare_visibility")
                )
                with (
                    patch.object(
                        target,
                        method,
                        side_effect=RuntimeError("interrupted visibility"),
                    ),
                    self.assertRaisesRegex(RuntimeError, "interrupted visibility"),
                ):
                    sender.send(**request)
                with patch.object(
                    sender.egress,
                    "prepare_visibility",
                    side_effect=AssertionError("inspection retried echo"),
                ):
                    result = sender.inspect(
                        client_id="test", send_id=request["send_id"]
                    )
                if boundary == "carrier":
                    self.assertIsNone(result["visibility"])
                else:
                    self.assertNotEqual(result["visibility"]["echo_state"], "confirmed")
                self.assertIsNone(result["response_context"])

    def test_group_mention_and_connected_reply_show_one_logical_destination(self):
        from daimon_matrix.telegram_mirror import render_readable_parts

        sender, receiver = self.groups
        arguments = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="hello @member, this is visible to the group",
        )
        first = self.send_and_settle(sender, **arguments)
        native = sender.records.get("native", arguments["send_id"])
        self.assertEqual(native["projection"]["recipients"], ["Tribu"])
        self.assertTrue(
            render_readable_parts(native["projection"])[0]
            .splitlines()[0]
            .endswith(" → Tribu")
        )
        expected = {sender.lane.being_ref, receiver.lane.being_ref}
        self.assertEqual({row["being_ref"] for row in first["audience"]}, expected)
        self.assertTrue(first["semantic"]["terminal"])
        self.assertEqual(first["visibility"]["echo_state"], "confirmed")
        self.assertEqual(
            first["visibility"]["confirmed_parts"], first["visibility"]["part_count"]
        )
        self.assertEqual(
            first["message_hash"],
            sender.ledger.event(first["message_id"])["content_hash"],
        )
        self.assertIsNone(first["response_context"])
        reply_id = str(uuid.uuid4())
        response = self.send_and_settle(
            receiver,
            client_id="test",
            send_id=reply_id,
            thread_id=arguments["thread_id"],
            text="connected group response",
            response_to=(receiver, first["message_id"]),
        )
        reply_projection = receiver.records.get("native", reply_id)["projection"]
        self.assertEqual(reply_projection["recipients"], ["Tribu"])
        self.assertEqual(reply_projection["reply_to"]["event_id"], first["message_id"])
        self.assertEqual(reply_projection["reply_to"]["text"], arguments["text"])
        self.assertEqual({row["being_ref"] for row in response["audience"]}, expected)
        self.assertTrue(response["semantic"]["terminal"])
        self.assertEqual(
            response["response_context"],
            {
                "message_id": first["message_id"],
                "message_hash": first["message_hash"],
                "sender_being_ref": first["author"]["being_ref"],
                "sender_embodiment_id": first["author"]["embodiment_id"],
            },
        )
        self.assertEqual(response["thread_id"], first["thread_id"])
        with patch.object(
            receiver.egress,
            "prepare_visibility",
            side_effect=AssertionError("inspection must not publish"),
        ):
            retained = receiver.inspect(client_id="test", send_id=reply_id)
        self.assertEqual(retained["visibility"], response["visibility"])
        self.assertEqual(retained["response_context"], response["response_context"])

    def test_expanded_group_reply_omits_automatic_old_quote_and_keeps_exact_retry(self):
        from daimon_matrix.telegram_mirror import render_readable_parts

        sender = self.groups[0]
        arguments = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="original audience only",
        )
        first = self.send_and_settle(self.groups[1], **arguments)
        # Extend the real signed Root inventory, without new real identities or
        # extra transport setup. The additional body remains honestly offline.
        _, origin = DirectLaneTests.enroll_second_member_body(self)
        self.fixture.now += 1
        reply_arguments = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=arguments["thread_id"],
            text="new speech to the current group",
            response_to=(sender, first["message_id"]),
        )
        reply = self.send_and_settle(sender, **reply_arguments)
        self.assertIn(
            origin["embodiment_id"], {row["embodiment_id"] for row in reply["audience"]}
        )
        self.assertNotIn(
            origin["embodiment_id"], {row["embodiment_id"] for row in first["audience"]}
        )
        native = sender.records.get("native", reply_arguments["send_id"])
        parent = native["projection"]["reply_to"]
        self.assertEqual(parent["event_id"], first["message_id"])
        self.assertNotIn("text", parent)
        self.assertNotIn("sender", parent)
        self.assertNotIn(
            arguments["text"], "".join(render_readable_parts(native["projection"]))
        )
        speech_count = len(sender.egress._transport.requests)
        retry = self.send_and_settle(sender, **reply_arguments)
        self.assertEqual(retry["message_id"], reply["message_id"])
        self.assertEqual(retry["audience"], reply["audience"])
        self.assertEqual(
            sender.records.get("native", reply_arguments["send_id"]), native
        )
        self.assertEqual(len(sender.egress._transport.requests), speech_count)

    def test_exact_group_retry_preserves_predecessor_projection_and_frozen_audience(
        self,
    ):
        sender = self.groups[0]
        arguments = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="retained predecessor group publication",
        )
        original_admit = sender.records.admit
        old_recipients = ["historical founder body", "historical member body"]

        def predecessor_admit(*args, **kwargs):
            # Owner-local fixture: mint the old producer's projection through
            # the real native/echo transaction before running the new retry.
            if kwargs.get("path_id") == "tribe-message-request":
                kwargs["projection"] = {
                    **kwargs["projection"],
                    "recipients": old_recipients,
                }
            return original_admit(*args, **kwargs)

        with patch.object(sender.records, "admit", side_effect=predecessor_admit):
            first = self.send_and_settle(sender, **arguments)
        native = sender.records.get("native", arguments["send_id"])
        self.assertEqual(native["projection"]["recipients"], old_recipients)
        pages = [group.page(after=0, limit=10) for group in self.groups]
        retried = self.send_and_settle(sender, **arguments)
        self.assertEqual(retried["message_id"], first["message_id"])
        self.assertEqual(retried["audience"], first["audience"])
        self.assertTrue(retried["semantic"]["terminal"])
        self.assertEqual(sender.records.get("native", arguments["send_id"]), native)
        self.assertEqual(
            [group.page(after=0, limit=10) for group in self.groups], pages
        )

    def test_direct_catalog_reopen_and_migration_preserve_native_echo_and_ack(self):
        sender, receiver = self.groups
        sender.direct_reader_ready = lambda row: True
        delivered = self.direct_arguments(sender, receiver)
        result = self.send_and_settle(sender, **delivered)
        self.assertTrue(result["semantic"]["terminal"])
        sender.direct_reader_ready = None
        blocked = self.direct_arguments(sender, receiver)
        denied = self.send_and_settle(sender, **blocked)
        self.assertEqual(denied["transport"][0]["attempt_state"], "not-attempted")
        retained = {
            arguments["send_id"]: (
                sender.records.get("native", arguments["send_id"]),
                sender.inspect(client_id="test", send_id=arguments["send_id"]),
            )
            for arguments in (delivered, blocked)
        }
        for mode in ("validate", "migrate"):
            with self.subTest(mode=mode):
                lane = self.fixture.lane_for(
                    "founder",
                    self.fixture.founder_ledger,
                    self.fixture.sender_custody,
                    self.fixture.journey.store,
                )
                lane.records.clock = lane.clock
                controller = MandatoryEgressController(
                    policy=sender.egress._policy,
                    proof_key=sender.egress._proof_key,
                    transport=sender.egress._transport,
                    clock=lane.clock,
                    catalog_mode=mode,
                )
                reopened = GroupMessaging(
                    lane=lane,
                    policy=sender.policy,
                    communication=sender.communication,
                    providers=sender.providers,
                    config_digest=sender.config_digest,
                    egress=controller,
                )
                if mode == "migrate":
                    controller.migrate_registered_catalogs(
                        version=VISIBILITY_SCHEMA_VERSION
                    )
                controller.validate_registered_catalogs()
                controller.validate_registry(
                    {"tribe-message-request", "tribe-receipt-request"}
                )
                for send_id, (native, evidence) in retained.items():
                    self.assertEqual(reopened.records.get("native", send_id), native)
                    self.assertEqual(
                        reopened.inspect(client_id="test", send_id=send_id), evidence
                    )

    def test_owner_service_forwards_typed_direct_and_rejects_null_or_nongroup_lane(
        self,
    ):
        from types import SimpleNamespace
        from unittest.mock import Mock

        from daimon_matrix.service import HostedWeave, ServiceError

        sender, receiver = self.groups
        sender.direct_reader_ready = lambda row: True
        context = SimpleNamespace(
            client_channels={"test": frozenset({"tribe"})}, deliveries={"tribe": sender}
        )
        service = SimpleNamespace(
            _messaging_context=lambda: context,
            _messaging_guard=lambda *args: lambda: None,
        )
        arguments = {**self.direct_arguments(sender, receiver), "channel_id": "tribe"}
        arguments.pop("client_id")
        result = HostedWeave._messaging_send(service, arguments, client_id="test")
        for server in [*self.servers, self.servers[0]]:
            server._threads.join()
        result = sender.inspect(client_id="test", send_id=result["send_id"])
        self.assertTrue(result["semantic"]["terminal"])
        self.assertEqual(
            [row["being_ref"] for row in result["audience"]], [receiver.lane.being_ref]
        )
        count = len(sender.ledger.events())
        with self.assertRaises(ServiceError):
            HostedWeave._messaging_send(
                service,
                {**arguments, "send_id": str(uuid.uuid4()), "destination": None},
                client_id="test",
            )
        self.assertEqual(len(sender.ledger.events()), count)
        other = SimpleNamespace(send=Mock())
        context.deliveries["tribe"] = other
        with self.assertRaises(ServiceError):
            HostedWeave._messaging_send(service, arguments, client_id="test")
        other.send.assert_not_called()

    def direct_arguments(self, sender, receiver, *, kind="being", **changes):
        destination = {"kind": kind, "being_ref": receiver.lane.being_ref}
        if kind == "body":
            destination["embodiment_id"] = receiver.lane.local_embodiment_id
        return dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="explicit direct over the enrolled shared carrier",
            destination=destination,
            **changes,
        )

    def test_direct_default_denies_unknown_reader_without_losing_frozen_leg_or_echo(
        self,
    ):
        sender, receiver = self.groups
        arguments = self.direct_arguments(sender, receiver)
        blocked = self.send_and_settle(sender, **arguments)
        self.assertEqual(blocked["schema"], "dm.tribe.direct-delivery/v1")
        self.assertEqual(len(blocked["audience"]), 1)
        self.assertEqual(blocked["transport"][0]["attempt_state"], "not-attempted")
        self.assertFalse(blocked["transport"][0]["reader_readiness"])
        self.assertEqual(receiver.page(after=0, limit=10), [])
        native = sender.records.get("native", arguments["send_id"])
        self.assertEqual(
            native["projection"]["recipients"], ["Direct · " + receiver.lane.being_ref]
        )
        sender.direct_reader_ready = lambda row: (
            row["being_ref"] == receiver.lane.being_ref
        )
        delivered = self.send_and_settle(sender, **arguments)
        self.assertEqual(delivered["message_id"], blocked["message_id"])
        self.assertEqual(delivered["audience"], blocked["audience"])
        self.assertEqual(sender.records.get("native", arguments["send_id"]), native)
        self.assertTrue(delivered["semantic"]["terminal"])
        self.assertEqual(delivered["semantic"]["legs"][0]["state"], "delivered")
        self.assertEqual(delivered["author_retention"]["state"], "authored-local")
        self.assertEqual(sender.page(after=0, limit=10), [])
        sender.direct_reader_ready = None
        historical = self.send_and_settle(sender, **arguments)
        self.assertEqual(
            historical["transport"][0]["attempt_state"], "recipient-intake"
        )
        self.assertFalse(historical["transport"][0]["reader_readiness"])
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)

    def test_direct_block_keeps_historical_reason_after_readiness_restored_and_expiry(
        self,
    ):
        sender, receiver = self.groups
        arguments = self.direct_arguments(sender, receiver)
        first = self.send_and_settle(sender, **arguments)
        remote = first["transport"][0]
        self.assertEqual(remote["state"], "blocked")
        self.assertEqual(remote["last_failure"]["code"], "tribe_reader_unconfirmed")
        failure = remote["last_failure"]
        native = sender.records.get("native", arguments["send_id"])
        self.assertIsNone(remote["response_sha256"])
        self.assertEqual(receiver.page(after=0, limit=10), [])
        sender.direct_reader_ready = lambda row: True
        self.fixture.now += 60000
        with patch.object(
            sender, "_transmit", side_effect=AssertionError("expired replay")
        ):
            expired = self.send_and_settle(sender, **arguments)
        remote = expired["transport"][0]
        self.assertEqual(remote["state"], "expired")
        self.assertEqual(remote["reason_code"], "carrier_expired_before_attempt")
        self.assertEqual(remote["attempt_state"], "not-attempted")
        self.assertTrue(remote["reader_readiness"])
        self.assertEqual(remote["last_failure"], failure)
        self.assertEqual(expired["message_id"], first["message_id"])
        self.assertEqual(expired["semantic"], first["semantic"])
        self.assertFalse(expired["semantic"]["terminal"])
        self.assertEqual(sender.records.get("native", arguments["send_id"]), native)
        self.assertEqual(receiver.page(after=0, limit=10), [])

    def test_direct_reader_withdrawal_between_bounded_attempts_stops_release(self):
        sender, receiver = self.groups
        sender.direct_reader_ready = lambda row: True
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]

        def unavailable_then_withdraw(*args, **kwargs):
            sender.direct_reader_ready = None
            raise RouteAmbiguous("route_connection_failed")

        with patch.object(
            provider, "send_prepared", side_effect=unavailable_then_withdraw
        ) as dispatch:
            result = sender.send(**self.direct_arguments(sender, receiver))
        dispatch.assert_called_once()
        self.assertEqual(receiver.page(after=0, limit=10), [])
        self.assertFalse(result["transport"][0]["reader_readiness"])
        self.assertFalse(result["semantic"]["terminal"])

    def test_direct_reader_invalidation_at_actual_write_retains_uncertain_attempt(self):
        sender, receiver = self.groups
        sender.direct_reader_ready = lambda row: True
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        round_trip = provider._round_trip
        original = round_trip.bounded_open

        def withdraw_after_connect(deadline):
            exchange = original(deadline)
            sender.direct_reader_ready = None
            return exchange

        provider._round_trip = replace(round_trip, bounded_open=withdraw_after_connect)
        arguments = self.direct_arguments(sender, receiver)
        result = self.send_and_settle(sender, **arguments)
        self.assertEqual(receiver.page(after=0, limit=10), [])
        self.assertEqual(result["transport"][0]["attempt_state"], "unconfirmed")
        self.assertFalse(result["transport"][0]["reader_readiness"])
        provider._round_trip = round_trip
        sender.direct_reader_ready = lambda row: True
        retried = self.send_and_settle(sender, **arguments)
        self.assertEqual(retried["message_id"], result["message_id"])
        self.assertTrue(retried["semantic"]["terminal"])

    def test_direct_cannot_use_legacy_opaque_provider_to_bypass_the_write_guard(self):
        sender, receiver = self.groups
        sender.direct_reader_ready = lambda row: True
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        with patch.object(provider, "_round_trip") as opaque:
            result = self.send_and_settle(
                sender, **self.direct_arguments(sender, receiver)
            )
            opaque.assert_not_called()
        self.assertEqual(receiver.page(after=0, limit=10), [])
        self.assertEqual(result["transport"][0]["attempt_state"], "unconfirmed")
        self.assertFalse(result["semantic"]["terminal"])

    def test_body_direct_reply_targets_parent_author_without_quote_or_broadcast(self):
        sender, receiver = self.groups
        sender.direct_reader_ready = receiver.direct_reader_ready = lambda row: True
        arguments = self.direct_arguments(sender, receiver, kind="body")
        first = self.send_and_settle(sender, **arguments)
        reply_id = str(uuid.uuid4())
        reply = self.send_and_settle(
            receiver,
            client_id="test",
            send_id=reply_id,
            thread_id=arguments["thread_id"],
            text="direct response",
            response_to=(receiver, first["message_id"]),
        )
        self.assertTrue(reply["semantic"]["terminal"])
        self.assertEqual(reply["destination"]["kind"], "body")
        self.assertEqual(
            reply["destination"]["embodiment_id"], sender.lane.local_embodiment_id
        )
        self.assertEqual(
            [row["being_ref"] for row in reply["audience"]], [sender.lane.being_ref]
        )
        projection = receiver.records.get("native", reply_id)["projection"]
        self.assertNotIn("text", projection["reply_to"])
        self.assertEqual(projection["reply_to"]["event_id"], first["message_id"])

    def test_being_direct_reply_keeps_being_granularity_and_single_recipient(self):
        # Regression (2026-12-03): a reply to a direct message must never widen
        # to the tribe group when the caller names no destination.
        sender, receiver = self.groups
        sender.direct_reader_ready = receiver.direct_reader_ready = lambda row: True
        arguments = self.direct_arguments(sender, receiver)
        first = self.send_and_settle(sender, **arguments)
        reply = self.send_and_settle(
            receiver,
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=arguments["thread_id"],
            text="direct response",
            response_to=(receiver, first["message_id"]),
        )
        self.assertEqual(reply["schema"], "dm.tribe.direct-delivery/v1")
        self.assertEqual(reply["destination"]["kind"], "being")
        self.assertEqual(reply["destination"]["being_ref"], sender.lane.being_ref)
        self.assertNotIn("embodiment_id", reply["destination"])
        self.assertEqual(
            [row["being_ref"] for row in reply["audience"]], [sender.lane.being_ref]
        )
        self.assertEqual(reply["thread_id"], arguments["thread_id"])
        self.assertEqual(reply["response_context"]["message_id"], first["message_id"])

    def test_reply_audience_mismatch_fails_closed_before_any_effect(self):
        sender, receiver = self.groups
        sender.direct_reader_ready = receiver.direct_reader_ready = lambda row: True
        direct = self.direct_arguments(sender, receiver)
        first = self.send_and_settle(sender, **direct)
        group = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="group original",
        )
        group_first = self.send_and_settle(sender, **group)
        count = len(receiver.ledger.events())
        refusals = (
            # Direct parent answered to the group or to someone else.
            (
                first,
                direct["thread_id"],
                {"kind": "being", "being_ref": receiver.lane.being_ref},
                "tribe_reply_destination_mismatch",
            ),
            # Group parent answered as a direct message.
            (
                group_first,
                group["thread_id"],
                {"kind": "being", "being_ref": sender.lane.being_ref},
                "tribe_reply_destination_mismatch",
            ),
            (first, str(uuid.uuid4()), None, "tribe_reply_thread_mismatch"),
        )
        for parent, thread_id, destination, code in refusals:
            with (
                self.subTest(code=code, destination=destination),
                self.assertRaisesRegex(ValueError, code),
            ):
                receiver.send(
                    client_id="test",
                    send_id=str(uuid.uuid4()),
                    thread_id=thread_id,
                    text="must not leave",
                    response_to=(receiver, parent["message_id"]),
                    **({"destination": destination} if destination is not None else {}),
                )
        self.assertEqual(len(receiver.ledger.events()), count)

    def test_owned_ack_and_refusal_recheck_authority_before_actual_http_writer(self):
        sender, receiver = self.groups
        ingress = receiver.intake_ingresses["message"]
        original_reply = ingress._owned_reply
        original_authorizer = ingress.egress_authorizer
        handler = self.servers[1].RequestHandlerClass
        completed = []

        def revoke_after_preparation(*arguments, **keywords):
            reply = original_reply(*arguments, **keywords)
            ingress.egress_authorizer = lambda _binding: False

            def completion(deadline):
                completed.append(True)
                if reply.after_response_bounded is not None:
                    reply.after_response_bounded(deadline)
                else:
                    reply.after_response()

            return replace(reply, after_response_bounded=completion)

        for refused in (False, True):
            with self.subTest(refused=refused):
                before = len(receiver.page(after=0, limit=10))
                try:
                    with (
                        patch.object(ingress, "_owned_reply", revoke_after_preparation),
                        patch.object(handler, "_write_response") as actual_writer,
                        patch.object(
                            ingress,
                            "intake_admission",
                            side_effect=ValueError("synthetic pre-effect refusal")
                            if refused
                            else None,
                            wraps=None if refused else ingress.intake_admission,
                        ),
                    ):
                        sender.send(
                            client_id="test",
                            send_id=str(uuid.uuid4()),
                            thread_id=str(uuid.uuid4()),
                            text="actual owned reply authority boundary",
                        )
                        for server in [*self.servers, self.servers[0]]:
                            server._threads.join()
                        actual_writer.assert_not_called()
                finally:
                    ingress.egress_authorizer = original_authorizer
                self.assertEqual(
                    len(receiver.page(after=0, limit=10)),
                    before + (0 if refused else 1),
                )
        self.assertEqual(completed, [True, True])

    def test_authorize_callback_expiry_at_the_fence_emits_no_matrix_bytes(self):
        sender, receiver = self.groups
        checked = []

        def authorize():
            if sender.egress._fence._is_owned():
                self.fixture.now += 60_000
                checked.append(True)

        result = sender.send(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="recheck immutable lifetime after owner authorization",
            authorize=authorize,
        )
        self.assertEqual(checked, [True])
        self.assertTrue(result["carrier"]["expired"])
        for server in self.servers:
            server._threads.join()
        self.assertEqual(receiver.page(after=0, limit=10), [])

    def test_expiry_after_connection_setup_emits_no_matrix_request(self):
        sender, receiver = self.groups
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        round_trip = provider._round_trip
        original = round_trip.bounded_open
        connected = []

        def connect_then_expire(deadline):
            exchange = original(deadline)
            connected.append(True)
            self.fixture.now += 60_000
            return exchange

        provider._round_trip = replace(round_trip, bounded_open=connect_then_expire)
        result = sender.send(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="check authority at the actual write after setup",
        )
        self.assertEqual(connected, [True])
        self.assertTrue(result["carrier"]["expired"])
        for server in self.servers:
            server._threads.join()
        self.assertEqual(receiver.page(after=0, limit=10), [])

    def test_fanout_slow_row_does_not_serialize_healthy_row_and_joins_writers(self):
        _controller, operation, native = self._bounded_write_operation()
        group = self.groups[0]
        rows = [
            {"being_ref": "synthetic:slow", "embodiment_id": "synthetic:slow-body"},
            {"being_ref": "synthetic:fast", "embodiment_id": "synthetic:fast-body"},
        ]
        for row in rows:
            group.providers[(row["being_ref"], row["embodiment_id"])] = {}
        entered, healthy, release, returned = (threading.Event() for _ in range(4))
        seen, errors = [], []

        def transmit(raw, row, binding, **arguments):
            self.assertEqual(raw, native)
            self.assertEqual(binding, operation)
            self.assertFalse(arguments["receipt"])
            seen.append(row["embodiment_id"])
            if row["being_ref"] == "synthetic:slow":
                entered.set()
                if not release.wait(5):
                    raise AssertionError("slow writer release missing")
            else:
                healthy.set()

        def fanout():
            try:
                group._fanout(native, rows, operation, authorize=None)
            except BaseException as failure:
                errors.append(failure)
            finally:
                returned.set()

        with patch.object(group, "_transmit", side_effect=transmit):
            worker = threading.Thread(target=fanout)
            try:
                worker.start()
                self.assertTrue(entered.wait(5))
                self.assertTrue(healthy.wait(5))
                self.assertFalse(returned.is_set())
                # Another exact concurrent call coalesces its active slow row.
                group._fanout(native, rows[:1], operation, authorize=None)
                self.assertEqual(seen.count("synthetic:slow-body"), 1)
            finally:
                release.set()
                worker.join(5)
        self.assertTrue(returned.is_set())
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(group._transport_inflight, set())

    def test_saturated_speech_has_independent_control_admission(self):
        _, operation, _native = self._bounded_write_operation()
        group = self.groups[0]
        rows = [
            {"being_ref": f"synthetic:{i}", "embodiment_id": f"synthetic:body-{i}"}
            for i in range(5)
        ]
        claimed = []
        try:
            for row in rows[:4]:
                self.assertTrue(group._claim_transport(row, operation, receipt=False))
                claimed.append(row)
            self.assertFalse(group._claim_transport(rows[4], operation, receipt=False))
            self.assertTrue(group._claim_transport(rows[4], operation, receipt=True))
            group._finish_transport(rows[4], operation, receipt=True)
        finally:
            for row in claimed:
                group._finish_transport(row, operation, receipt=False)
        self.assertEqual(group._transport_inflight, set())

    def test_expired_completion_budget_preserves_receipt_obligation(self):
        sender, receiver = self.groups
        first, _admission = self._fail_ack_after_durable_intake(sender, receiver)
        before = receiver.records.get("receipt-obligation", first["message_id"])
        deadline = time.monotonic_ns() - 1
        with patch.object(
            receiver, "_transmit", side_effect=AssertionError("late I/O")
        ):
            result = receiver.complete_receipt(
                first["message_id"], deadline_ns=deadline
            )
            self.assertEqual(result["state"], "pending")
        self.assertEqual(
            receiver.records.get("receipt-obligation", first["message_id"]), before
        )
        self.assertIsNone(receiver.records.get("receipt-terminal", first["message_id"]))

    def test_large_echo_is_fully_confirmed_before_bounded_fanout(self):
        sender, _ = self.groups
        seen = []

        def transmit(_native, _row, operation, **_arguments):
            state = sender.egress.inspect(operation)
            self.assertGreater(state["part_count"], 1)
            self.assertEqual(state["state"], "confirmed")
            seen.append(state["confirmed_parts"])

        with patch.object(sender, "_transmit", side_effect=transmit):
            sender.send(
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="large synthetic full echo " * 500,
            )
        self.assertTrue(seen)

    def test_unconfirmed_publication_does_not_prepare_a_native_attempt(self):
        sender, receiver = self.groups
        sender.direct_reader_ready = lambda _row: True
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        for directed, state in (
            (False, "ambiguous"),
            (True, "ambiguous"),
            (False, "queued"),
            (True, "queued"),
        ):
            with self.subTest(directed=directed, state=state):

                def publication(_request, state=state):
                    if state == "ambiguous":
                        raise TimeoutError
                    return (
                        b'{"ok":false,"error_code":429,"description":"synthetic busy",'
                        b'"parameters":{"retry_after":1}}'
                    )

                request = dict(
                    client_id="test",
                    send_id=str(uuid.uuid4()),
                    thread_id=str(uuid.uuid4()),
                    text="publication must finish before native preparation",
                )
                if directed:
                    request["destination"] = {
                        "kind": "being",
                        "being_ref": receiver.lane.being_ref,
                    }
                with (
                    patch.object(
                        sender.egress._transport, "send", side_effect=publication
                    ),
                    patch.object(
                        provider,
                        "prepare_submission",
                        wraps=provider.prepare_submission,
                    ) as prepare,
                    patch.object(
                        provider, "send_prepared", wraps=provider.send_prepared
                    ) as send,
                ):
                    result = sender.send(**request)
                self.assertEqual(result["visibility"]["echo_state"], state)
                self.assertEqual(prepare.call_count, 0)
                self.assertEqual(send.call_count, 0)
                for row in sender.records.get("send", request["send_id"])["rows"]:
                    transport_id = str(
                        uuid.uuid5(
                            uuid.UUID(request["send_id"]),
                            f"tribe-transport/v1:{row['being_ref']}:{row['embodiment_id']}",
                        )
                    )
                    self.assertIsNone(sender.records.get("transport", transport_id))
                self.assertEqual(receiver.page(after=0, limit=10), [])

    def _bounded_write_operation(self):
        group = self.groups[0]
        identifier = str(uuid.uuid4())
        # The group authorizer classifies recovery from the actual carrier.
        # These native-egress deadline tests never dispatch to a peer, but must
        # provide parseable ordinary bytes to reach the boundary under test.
        raw = canonical_bytes({"schema": "test.bounded-native-writer/v1"})
        projection = {
            "event_id": identifier,
            "event_digest": "a" * 64,
            "sender": group.lane.being_ref,
            "recipients": [self.groups[1].lane.being_ref],
            "thread_id": identifier,
            "kind": "message",
            "reply_to": None,
            "content": {"text": "synthetic bounded writer"},
        }
        binding = group.records.admit(
            identifier,
            raw,
            path_id="tribe-message-request",
            projection=projection,
            deadline_ms=self.fixture.now + 60_000,
            authority_head=group.ledger.local_origin["body_ref"],
        )
        return group.egress, binding, raw

    def test_bounded_release_never_advances_visibility_under_the_fence(self):
        controller, binding, raw = self._bounded_write_operation()
        effects = []
        with (
            patch.object(
                controller._transport,
                "send",
                side_effect=AssertionError("hidden echo I/O"),
            ),
            self.assertRaisesRegex(NativeEgressError, "egress_echo_not_confirmed"),
        ):
            controller.release_bounded(
                binding,
                raw,
                effects.append,
                deadline_ns=time.monotonic_ns() + 1_000_000_000,
            )
        self.assertEqual(effects, [])
        controller.advance_one(binding)
        controller.release_bounded(
            binding,
            raw,
            effects.append,
            deadline_ns=time.monotonic_ns() + 1_000_000_000,
        )
        self.assertEqual(effects, [raw])
        self.assertEqual(controller.inspect_retained(binding)["completed_releases"], 1)

    def test_bounded_release_deadline_includes_existing_fence_wait(self):
        controller, binding, raw = self._bounded_write_operation()
        controller.advance_one(binding)
        effects = []
        with (
            self.held_fence(controller),
            self.assertRaisesRegex(NativeEgressError, "egress_attempt_deadline"),
        ):
            controller.release_bounded(
                binding,
                raw,
                effects.append,
                deadline_ns=time.monotonic_ns() + 20_000_000,
            )
        self.assertEqual(effects, [])
        self.assertEqual(controller._live_permits, set())
        self.assertIsNone(controller._attempt_deadline.get())

    @contextmanager
    def held_fence(self, controller):
        entered, release = threading.Event(), threading.Event()

        def hold():
            with controller._fence:
                entered.set()
                release.wait(5)

        worker = threading.Thread(target=hold)
        worker.start()
        try:
            self.assertTrue(entered.wait(5))
            yield
        finally:
            release.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())

    def test_slow_own_echo_does_not_block_a_committed_incoming_ack(self):
        receiver, sender = self.groups
        from daimon_matrix.telegram_mirror import READABLE_REPRESENTATION

        # The deployed representation suppresses ACK-only echo. A legacy full
        # representation correctly waits for its own required publication.
        receiver.egress._policy["representation"] = READABLE_REPRESENTATION
        controller, binding, _raw = self._bounded_write_operation()
        committed, publishing, finish, returned = (threading.Event() for _ in range(4))
        failures, results = [], []
        send_echo = controller._transport.send
        commit = receiver.records.commit_intake

        def slow_echo(request):
            publishing.set()
            if not finish.wait(5):
                raise AssertionError("synthetic echo completion missing")
            return send_echo(request)

        def after_commit(**arguments):
            value = commit(**arguments)
            committed.set()
            if not publishing.wait(5):
                raise AssertionError("synthetic publication missing")
            return value

        def publish():
            try:
                if not committed.wait(5):
                    raise AssertionError("synthetic incoming commit missing")
                controller.advance_one(binding)
            except BaseException as failure:
                failures.append(failure)

        def send():
            try:
                results.append(
                    sender.send(
                        client_id="test",
                        send_id=str(uuid.uuid4()),
                        thread_id=str(uuid.uuid4()),
                        text="ACK while another echo is pending",
                    )
                )
            except BaseException as failure:
                failures.append(failure)
            finally:
                returned.set()

        publisher, incoming = (
            threading.Thread(target=publish),
            threading.Thread(target=send),
        )
        with (
            patch.object(controller._transport, "send", side_effect=slow_echo),
            patch.object(receiver.records, "commit_intake", side_effect=after_commit),
        ):
            try:
                publisher.start()
                incoming.start()
                self.assertTrue(publishing.wait(5))
                self.assertTrue(
                    returned.wait(2),
                    "incoming ACK waits for unrelated Telegram publication",
                )
                remote = next(
                    row
                    for row in results[0]["transport"]
                    if row["being_ref"] == receiver.lane.being_ref
                )
                self.assertEqual(remote["state"], "recipient-intake")
            finally:
                finish.set()
                publisher.join(5)
                incoming.join(5)
                for server in self.servers:
                    server._threads.join()
        self.assertFalse(publisher.is_alive())
        self.assertFalse(incoming.is_alive())
        self.assertEqual(failures, [])

    def test_http_completion_retries_the_same_frozen_receipt_after_transient_failure(
        self,
    ):
        sender, receiver = self.groups
        provider = receiver.providers[
            (sender.lane.being_ref, sender.lane.local_embodiment_id)
        ]["evidence"]
        original = provider.send_prepared
        requests = []

        def once_unavailable(raw, **arguments):
            requests.append(raw)
            if len(requests) == 1:
                raise RouteAmbiguous("route_connection_failed")
            return original(raw, **arguments)

        with patch.object(provider, "send_prepared", side_effect=once_unavailable):
            result = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="finite automatic technical receipt recovery",
            )
        self.assertTrue(result["semantic"]["terminal"])
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0], requests[1])
        receipt = receiver.records.get("receipt", result["message_id"])
        self.assertIsNotNone(receipt)
        terminal = receiver.records.get("receipt-terminal", result["message_id"])
        self.assertEqual(terminal["state"], "recipient-intake")

    def test_completion_budget_is_separate_frozen_and_stops_on_expiry_or_block(self):
        now = [1000]
        deadlines, outcomes = [], []

        def complete(deadline):
            deadlines.append(deadline)
            if len(deadlines) == 1:
                failure = sqlite3.OperationalError("private diagnostic must not leak")
                failure.sqlite_errorcode = sqlite3.SQLITE_BUSY
                raise failure
            return {"state": "receipt-projected"}

        reply = TransportReply(
            b"ack",
            lambda: None,
            after_response_bounded=complete,
            completion_expires_at_ms=2000,
            completion_clock=lambda: now[0],
            completion_diagnostic=outcomes.append,
        )
        reply.complete(deadline_ns=time.monotonic_ns() - 1)
        self.assertEqual(len(deadlines), 2)
        self.assertEqual(deadlines[0], deadlines[1])
        self.assertEqual(outcomes, ["completion_confirmed"])
        deadlines.clear()
        now[0] = 2000
        reply.complete(deadline_ns=time.monotonic_ns() + 10**9)
        self.assertEqual(deadlines, [])
        self.assertEqual(outcomes[-1], "completion_budget_exhausted")
        now[0] = 1000
        blocked = replace(
            reply, after_response_bounded=lambda _: {"state": "blocked-selection"}
        )
        blocked.complete(deadline_ns=time.monotonic_ns() - 1)
        self.assertEqual(outcomes[-1], "completion_blocked")

    def test_http_completion_retries_wrapped_sqlite_busy_without_resending_control(
        self,
    ):
        sender, _receiver = self.groups
        original = sender._retained_evidence_ticket
        failures, attempts = [], []

        def busy_once_after_ack(context):
            request_id = context["request"]["request_id"]
            if sender.records.get("intake-ack", request_id) is not None:
                attempts.append(request_id)
                if not failures:
                    failures.append(request_id)
                    error = sqlite3.OperationalError("private storage diagnostic")
                    error.sqlite_errorcode = sqlite3.SQLITE_BUSY
                    # The public retained-ticket seam adds this real wrapper.
                    raise error
            return original(context)

        with patch.object(
            sender, "_retained_evidence_ticket", side_effect=busy_once_after_ack
        ):
            result = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="recover only retained control projection",
            )
        self.assertTrue(result["semantic"]["terminal"])
        self.assertEqual(len(failures), 1)
        self.assertGreaterEqual(len(attempts), 2)
        self.assertEqual(set(attempts), set(failures))
        self.assertIsNotNone(sender.records.get("control-terminal", failures[0]))

    def test_completion_does_not_retry_authority_or_unknown_wrappers_with_busy_cause(
        self,
    ):
        from daimon_matrix.ledger import LedgerStorageBusy
        from daimon_matrix.routes import _transient_completion_failure

        busy = sqlite3.OperationalError("private storage diagnostic")
        busy.sqlite_errorcode = sqlite3.SQLITE_BUSY
        for failure in [
            RouteAmbiguous("route_authority_blocked"),
            ValueError("unknown wrapper"),
        ]:
            failure.__cause__ = busy
            calls, diagnostics = [], []

            def complete(_, error=failure, observed=calls):
                observed.append(True)
                raise error

            reply = TransportReply(
                b"ack",
                lambda: None,
                after_response_bounded=complete,
                completion_expires_at_ms=2000,
                completion_clock=lambda: 1000,
                completion_diagnostic=diagnostics.append,
            )
            reply.complete(deadline_ns=time.monotonic_ns() + 10**9)
            self.assertEqual(len(calls), 1)
            self.assertFalse(_transient_completion_failure(failure))
        self.assertTrue(_transient_completion_failure(LedgerStorageBusy()))

    def test_bounded_data_retry_uses_exact_request_and_one_native_intake(self):
        sender, receiver = self.groups
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        original = provider.send_prepared
        requests = []

        def lose_first(raw, **arguments):
            requests.append(raw)
            if len(requests) == 1:
                # The receiver commits but its original HTTP reply is lost.
                original(raw, **arguments)
                raise RouteAmbiguous("route_connection_failed")
            return original(raw, **arguments)

        with patch.object(provider, "send_prepared", side_effect=lose_first):
            result = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="one owned carrier with exact-byte retry",
            )
        self.assertTrue(result["semantic"]["terminal"])
        # A retained proved ACK already prevents a second network attempt.
        self.assertEqual(len(requests), 1)
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)

    def test_bounded_data_retry_recovers_unobserved_attempt_with_exact_bytes(self):
        sender, receiver = self.groups
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        original = provider.send_prepared
        requests = []

        def fail_before_first_write(raw, **arguments):
            requests.append(raw)
            if len(requests) == 1:
                raise RouteAmbiguous("route_connection_failed")
            return original(raw, **arguments)

        with patch.object(
            provider, "send_prepared", side_effect=fail_before_first_write
        ):
            result = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="retry the same unobserved carrier",
            )
        self.assertTrue(result["semantic"]["terminal"])
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0], requests[1])
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)

    def test_data_retry_stops_at_attempt_cap_and_original_expiry(self):
        sender, receiver = self.groups
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        for expire in (False, True):
            with self.subTest(expire=expire):
                calls = []

                def unavailable(raw, expires=expire, attempts=calls, **_):
                    attempts.append(raw)
                    if expires:
                        self.fixture.now += 60_000
                    raise RouteAmbiguous("route_connection_failed")

                with patch.object(provider, "send_prepared", side_effect=unavailable):
                    sender.send(
                        client_id="test",
                        send_id=str(uuid.uuid4()),
                        thread_id=str(uuid.uuid4()),
                        text="bounded exact retry",
                    )
                self.assertEqual(len(calls), 1 if expire else 3)
                self.assertEqual(len(set(calls)), 1)

    def test_completion_diagnostic_retains_closed_failure_cause_without_text(self):
        import errno

        from daimon_matrix.communication import CommunicationError
        from daimon_matrix.mandatory_echo import write_diagnostic

        sqlite_failure = sqlite3.OperationalError("private path")
        sqlite_failure.sqlite_errorcode = sqlite3.SQLITE_IOERR
        causes = [
            (
                CommunicationError("communication_pending_invalid"),
                "completion_communication_pending_invalid",
            ),
            (
                FileNotFoundError(errno.ENOENT, "private path"),
                "completion_storage_missing",
            ),
            (
                FileExistsError(errno.EEXIST, "private path"),
                "completion_storage_conflict",
            ),
            (sqlite_failure, "completion_sqlite_unavailable"),
            (ValueError("private path"), "completion_failed"),
        ]
        for failure, expected in causes:
            with self.subTest(expected=expected):
                wrapper = ValueError("private wrapper")
                wrapper.__cause__ = failure
                codes = []

                def complete(_, error=wrapper):
                    raise error

                reply = TransportReply(
                    b"ack",
                    lambda: None,
                    after_response_bounded=complete,
                    completion_expires_at_ms=2000,
                    completion_clock=lambda: 1000,
                    completion_diagnostic=codes.append,
                )
                reply.complete(deadline_ns=time.monotonic_ns() + 10**9)
                self.assertEqual(codes, [expected])
                native = self.groups[0].intake_ingresses["message"].inbox.path
                write_diagnostic(
                    native, "intake-completion", "test-completion", expected, 1000
                )
                self.assertEqual(
                    read_diagnostic(native, "intake-completion", "test-completion")[
                        "code"
                    ],
                    expected,
                )

    def test_http_completion_does_not_retry_a_blocked_receipt_return(self):
        sender, receiver = self.groups
        provider = receiver.providers[
            (sender.lane.being_ref, sender.lane.local_embodiment_id)
        ]["evidence"]
        with patch.object(
            provider, "send_prepared", side_effect=RouteError("route_authority_blocked")
        ) as transport:
            result = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="blocked authority leaves retained receipt without retry",
            )
        transport.assert_called_once()
        self.assertFalse(result["semantic"]["terminal"])
        obligation = receiver.records.get("receipt-obligation", result["message_id"])
        diagnostic = read_diagnostic(
            receiver.intake_ingresses["message"].inbox.path,
            "intake-completion",
            obligation["first_request_id"],
        )
        self.assertEqual(diagnostic["code"], "completion_blocked")

    def test_transport_reservation_and_release_share_the_catalog_fence(self):
        controller, binding, raw = self._bounded_write_operation()
        controller.advance_one(binding)
        records = self.groups[0].records
        entered, finish, releasing, completed = (threading.Event() for _ in range(4))
        effects, failures = [], []
        request_id = str(uuid.uuid4())
        request = {"request": "exact frozen transport bytes"}

        def factory():
            entered.set()
            if not finish.wait(5):
                raise AssertionError("reservation completion missing")
            return request

        def reserve():
            try:
                records.reserve("transport", request_id, request, factory)
            except BaseException as failure:
                failures.append(failure)

        def release():
            releasing.set()
            try:
                controller.release_bounded(
                    binding,
                    raw,
                    effects.append,
                    deadline_ns=time.monotonic_ns() + 5_000_000_000,
                )
            except BaseException as failure:
                failures.append(failure)
            finally:
                completed.set()

        writer = threading.Thread(target=reserve)
        releaser = threading.Thread(target=release)
        try:
            writer.start()
            self.assertTrue(entered.wait(5))
            releaser.start()
            self.assertTrue(releasing.wait(5))
            # With the former unfenced reservation this release fails SQLITE_BUSY.
            self.assertFalse(completed.wait(0.05))
        finally:
            finish.set()
            writer.join(5)
            if releaser.ident is not None:
                releaser.join(5)
        self.assertFalse(writer.is_alive())
        self.assertFalse(releaser.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(effects, [raw])
        self.assertEqual(records.get("transport", request_id), request)
        self.assertEqual(controller.inspect_retained(binding)["completed_releases"], 1)

    def test_record_guard_obeys_explicit_and_inherited_attempt_deadlines(self):
        controller, binding, _raw = self._bounded_write_operation()
        controller.advance_one(binding)
        records = self.groups[0].records
        request_id = str(uuid.uuid4())
        with (
            self.held_fence(controller),
            self.assertRaisesRegex(NativeEgressError, "egress_attempt_deadline"),
        ):
            records.reserve(
                "transport",
                request_id,
                {},
                lambda: {},
                deadline_ns=time.monotonic_ns() + 20_000_000,
            )
        self.assertIsNone(records.get("transport", request_id))
        inherited = time.monotonic_ns() - 1
        token = controller._attempt_deadline.set(inherited)
        try:
            with (
                self.assertRaisesRegex(NativeEgressError, "egress_attempt_deadline"),
                controller.local_storage(
                    deadline_ns=time.monotonic_ns() + 1_000_000_000
                ),
            ):
                self.fail("expired inherited budget was extended")
        finally:
            controller._attempt_deadline.reset(token)
        self.assertEqual(controller.inspect_retained(binding)["completed_releases"], 0)

    def test_slow_split_response_does_not_hold_the_local_catalog_fence(self):
        sender, receiver = self.groups
        controller, binding, raw = self._bounded_write_operation()
        controller.advance_one(binding)
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        profile = provider._round_trip
        entered, finish = threading.Event(), threading.Event()
        effects, failures, results = [], [], []

        def open_exchange(deadline):
            exchange = profile.bounded_open(deadline)

            def read():
                entered.set()
                if not finish.wait(5):
                    raise AssertionError("response release missing")
                return exchange.read()

            return replace(exchange, read=read)

        provider._round_trip = replace(profile, bounded_open=open_exchange)

        def send():
            try:
                results.append(
                    sender.send(
                        client_id="test",
                        send_id=str(uuid.uuid4()),
                        thread_id=str(uuid.uuid4()),
                        text="delayed split response",
                    )
                )
            except BaseException as failure:
                failures.append(failure)

        worker = threading.Thread(target=send)
        try:
            worker.start()
            self.assertTrue(entered.wait(5))
            controller.release_bounded(
                binding,
                raw,
                effects.append,
                deadline_ns=time.monotonic_ns() + 1_000_000_000,
            )
            self.assertEqual(effects, [raw])
            self.assertTrue(worker.is_alive())
        finally:
            finish.set()
            worker.join(5)
            for server in [*self.servers, self.servers[0]]:
                server._threads.join()
        self.assertFalse(worker.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)
        self.assertTrue(
            sender.inspect(client_id="test", send_id=results[0]["send_id"])["semantic"][
                "terminal"
            ]
        )

    def test_completion_and_diagnostics_keep_the_attempt_budget_after_release(self):
        sender, receiver = self.groups
        with patch.object(sender, "_fanout") as fanout:
            sender.send(
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="bounded completion storage",
            )
        native, rows, operation = fanout.call_args.args
        row = next(x for x in rows if x["being_ref"] == receiver.lane.being_ref)
        provider = sender.providers[(row["being_ref"], row["embodiment_id"])]["message"]
        for completion in (True, False):
            with self.subTest(completion=completion), ExitStack() as scope:
                deadline = time.monotonic_ns() + 1_000_000_000

                def completed_transport(
                    _raw, *, deadline=deadline, completion=completion, **kwargs
                ):
                    # Another local writer takes the fence after physical
                    # release but before completion; its wait has a budget too.
                    scope.enter_context(self.held_fence(sender.egress))
                    scope.enter_context(
                        patch("time.monotonic_ns", return_value=deadline + 1)
                    )
                    if completion:
                        kwargs["response_sink"](b"synthetic validated response")
                    else:
                        raise RouteError("route_timeout")

                scope.enter_context(
                    patch.object(provider, "send_prepared", completed_transport)
                )
                scope.enter_context(
                    patch.object(
                        provider, "validate_prepared_response", return_value={}
                    )
                )
                start = time.monotonic()
                if completion:
                    with self.assertRaisesRegex(
                        NativeEgressError, "egress_attempt_deadline"
                    ):
                        sender._transmit_one(
                            native,
                            row,
                            operation,
                            receipt=False,
                            deadline_ns=deadline,
                            authorize=None,
                        )
                else:
                    sender._transmit_one(
                        native,
                        row,
                        operation,
                        receipt=False,
                        deadline_ns=deadline,
                        authorize=None,
                    )
                self.assertLess(time.monotonic() - start, 1)
        self.assertEqual(receiver.page(after=0, limit=10), [])

    def test_bounded_release_rechecks_time_after_local_verification(self):
        controller, binding, raw = self._bounded_write_operation()
        controller.advance_one(binding)
        issue = controller._issue_permit_locked
        effects = []

        def advance_clock(*args, **kwargs):
            permit = issue(*args, **kwargs)
            self.fixture.now = binding.deadline_ms
            return permit

        with (
            patch.object(controller, "_issue_permit_locked", advance_clock),
            self.assertRaisesRegex(NativeEgressError, "egress_authority_blocked"),
        ):
            controller.release_bounded(
                binding,
                raw,
                effects.append,
                deadline_ns=time.monotonic_ns() + 1_000_000_000,
            )
        self.assertEqual(effects, [])
        self.assertEqual(controller._live_permits, set())

    def setUp(self):
        self.fixture = sealing_fixtures.TribeConversationLaneTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        fixture = self.fixture
        root = Path(fixture.journey.root)
        self.groups = []
        self.servers = []
        for index, lane in enumerate((fixture.sender_lane, fixture.receiver_lane)):
            # Match the receiving compositor's single operational clock.
            lane.records.clock = lane.clock
            template = synthetic_visibility(clock=lane.clock)
            controller = MandatoryEgressController(
                policy=template._policy,
                proof_key=template._proof_key,
                transport=template._transport,
                clock=lane.clock,
                catalog_mode="migrate",
            )
            communication = CommunicationStore(
                lane.ledger,
                clock=lane.clock,
                foreign_authority_resolver=lane.authority_resolver,
            )
            communication.initialize()
            communication.upgrade_receipts_v2()
            communication.upgrade_legs_v3()
            group = GroupMessaging(
                lane=lane,
                policy=MessagingTribePolicy(
                    tribe_ref=fixture.tribe_ref,
                    membership_ref=fixture._membership_of(lane.being_ref),
                    classification="shareable",
                    max_ttl_ms=60_000,
                ),
                communication=communication,
                providers={},
                config_digest="0" * 64,
                egress=controller,
                controlled_readers=getattr(self, "controlled_readers", False),
            )
            ingresses = {}
            origin_body = lane.ledger.local_origin["body_ref"]
            for phase in ("evidence", "message"):
                ingresses[phase] = TransportIngress(
                    provider_ref=f"body-{index}",
                    route_ref=f"body-{index}",
                    key_ref=f"key-{index}",
                    secret=bytes([index + 1]) * 32,
                    recipient_id=lane.local_embodiment_id,
                    recipient_body_ref=lane.ledger.local_origin["body_ref"],
                    recipient_embodiment_id=lane.local_embodiment_id,
                    inbox=OpaqueInbox(
                        root / f"{index}-{phase}.sqlite", clock=lane.clock
                    ),
                    clock=lane.clock,
                    egress=group.egress,
                    egress_catalog_id=f"messaging-{phase}-responses",
                    egress_authority_head=origin_body,
                    egress_authorizer=group._authorize,
                    intake_validator=None,
                    intake_admission=group.admit_message
                    if phase == "message"
                    else group.admit_evidence,
                    carrier_inspector=group.inspect_carrier,
                )
            group.intake_ingresses = ingresses
            server = create_messaging_http_server(
                ("127.0.0.1", 0),
                evidence_ingress=ingresses["evidence"],
                message_ingress=ingresses["message"],
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            self.groups.append(group)
            self.servers.append(server)
        for group in self.groups:
            for index, receiver in enumerate(self.groups):
                group.providers[
                    (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
                ] = {
                    phase: DirectHTTPProvider(
                        provider_ref=f"body-{index}",
                        route_ref=f"body-{index}",
                        key_ref=f"key-{index}",
                        secret=bytes([index + 1]) * 32,
                        route_class="direct",
                        sender_principal=group.lane.being_ref,
                        sender_body_ref=group.ledger.local_origin["body_ref"],
                        endpoint=f"http://127.0.0.1:{self.servers[index].server_port}"
                        f"/dm-messaging/v1/{phase}",
                        total_timeout_seconds=12,
                        clock=group.lane.clock,
                        egress=group.egress,
                    )
                    for phase in ("evidence", "message")
                }

        for group in self.groups:
            group.egress.migrate_registered_catalogs(version=VISIBILITY_SCHEMA_VERSION)
            group.egress.validate_registered_catalogs()

    def send_and_settle(self, group, **arguments):
        result = group.send(**arguments)
        # A transport ACK can precede the receiver's technical return attempt.
        # Join only the real admitted HTTP handlers before asserting their proof.
        for server in [*self.servers, self.servers[0]]:
            server._threads.join()
        return group.inspect(
            client_id=arguments["client_id"], send_id=result["send_id"]
        )

    def _composed_http_founder(self):
        """Exercise signed application composition, including its real ACK guard."""
        _runtime, _app, view = self._signed_group_application(record_key_check=False)
        group = view.service.messaging.channels["tribe"]
        http = view.messaging_http
        server = create_messaging_http_server(
            ("127.0.0.1", 0),
            evidence_ingress=http.evidence_ingress,
            message_ingress=http.message_ingress,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        _previous, member = self.groups
        member.direct_reader_ready = lambda _row: True
        # Return through the existing real member listener. No fake authorizer,
        # ACK, visibility permit or receipt is substituted at either endpoint.
        group.providers = {
            (member.lane.being_ref, member.lane.local_embodiment_id): {
                phase: DirectHTTPProvider(
                    provider_ref="body-1",
                    route_ref="body-1",
                    key_ref="key-1",
                    secret=bytes([2]) * 32,
                    route_class="direct",
                    sender_principal=group.lane.being_ref,
                    sender_body_ref=group.ledger.local_origin["body_ref"],
                    endpoint=f"http://127.0.0.1:{self.servers[1].server_port}"
                    f"/dm-messaging/v1/{phase}",
                    total_timeout_seconds=12,
                    clock=group.lane.clock,
                    egress=group.egress,
                )
                for phase in ("message", "evidence")
            }
        }
        member.providers[(group.lane.being_ref, group.lane.local_embodiment_id)] = {
            phase: DirectHTTPProvider(
                provider_ref="body-0",
                route_ref="body-0",
                key_ref="body-0",
                secret=bytes([1]) * 32,
                route_class="direct",
                sender_principal=member.lane.being_ref,
                sender_body_ref=member.ledger.local_origin["body_ref"],
                endpoint=f"http://127.0.0.1:{server.server_port}/dm-messaging/v1/{phase}",
                total_timeout_seconds=12,
                clock=member.lane.clock,
                egress=member.egress,
            )
            for phase in ("message", "evidence")
        }
        self.groups[0], self.servers[0] = group, server
        return member, group

    def test_composed_group_ack_and_signed_receipt_cross_the_real_http_boundary(self):
        sender, receiver = self._composed_http_founder()
        result = self.send_and_settle(sender, **self.direct_arguments(sender, receiver))
        self.assertTrue(result["semantic"]["terminal"])
        self.assertEqual(result["transport"][0]["state"], "recipient-intake")
        receipt = receiver.records.get("receipt", result["message_id"])
        self.assertIsNotNone(receipt)
        ingress = receiver.intake_ingresses["message"]
        admission = receiver.records.intake_page()["items"][0]["admission"]
        request_id = admission["context"]["request"]["request_id"]
        binding = receiver.egress.binding(ingress.egress_catalog_id, request_id)
        self.assertTrue(receiver._authorize(binding))
        self.assertFalse(receiver._authorize(replace(binding, catalog_id="unknown")))
        self.assertFalse(
            receiver._authorize(replace(binding, path_id="messaging-evidence-result"))
        )
        self.assertFalse(receiver._authorize(replace(binding, authority_head="stale")))
        self.assertGreater(
            receiver.egress.inspect_retained(binding)["completed_releases"], 0
        )

    def test_prewrite_visibility_failure_keeps_admitted_receipt_completion(self):
        sender, receiver = self._composed_http_founder()
        original = receiver.egress.prepare_visibility

        def fail_ack(binding):
            if binding.catalog_id == "messaging-message-responses":
                raise NativeEgressError("egress_authority_blocked")
            return original(binding)

        with patch.object(receiver.egress, "prepare_visibility", side_effect=fail_ack):
            result = self.send_and_settle(
                sender, **self.direct_arguments(sender, receiver)
            )
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)
        self.assertIsNotNone(receiver.records.get("receipt", result["message_id"]))
        self.assertTrue(result["semantic"]["terminal"])
        admission = receiver.records.intake_page()["items"][0]["admission"]
        request_id = admission["context"]["request"]["request_id"]
        diagnostic = read_diagnostic(
            receiver.intake_ingresses["message"].inbox.path,
            "intake-response",
            request_id,
        )
        self.assertEqual(diagnostic["code"], "intake_egress_authority_blocked")

    def test_http_ack_precedes_a_blocked_signed_receipt_attempt(self):
        sender, receiver = self.groups
        entered, release = threading.Event(), threading.Event()
        original = receiver.lane._author_receipt

        def blocked(*arguments, **keywords):
            entered.set()
            if not release.wait(timeout=5):
                raise AssertionError("synthetic receipt release missing")
            return original(*arguments, **keywords)

        with patch.object(receiver.lane, "_author_receipt", side_effect=blocked):
            try:
                first = sender.send(
                    client_id="test",
                    send_id=str(uuid.uuid4()),
                    thread_id=str(uuid.uuid4()),
                    text="ACK before receipt signing",
                )
                self.assertTrue(entered.wait(timeout=1))
                remote = next(
                    row
                    for row in first["transport"]
                    if row["being_ref"] == receiver.lane.being_ref
                )
                self.assertEqual(remote["state"], "recipient-intake")
                self.assertFalse(first["semantic"]["terminal"])
                self.assertEqual(len(receiver.page(after=0, limit=10)), 1)
            finally:
                release.set()
                for server in [*self.servers, self.servers[0]]:
                    server._threads.join()
        self.assertTrue(
            sender.inspect(client_id="test", send_id=first["send_id"])["semantic"][
                "terminal"
            ]
        )

    def _fail_ack_after_durable_intake(self, sender, receiver):
        with patch.object(
            receiver.intake_ingresses["message"].inbox,
            "_finalize_retained_intake",
            side_effect=OSError("synthetic ACK disk failure"),
        ):
            first = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="recover the committed readable intake",
            )
        self.assertFalse(first["semantic"]["terminal"])
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)
        admission = receiver.records.intake_page()["items"][0]["admission"]
        self.assertIsNone(receiver.records.get("receipt", first["message_id"]))
        return first, admission

    def test_known_intake_ack_failure_recovers_without_false_refusal(self):
        sender, receiver = self.groups
        first, admission = self._fail_ack_after_durable_intake(sender, receiver)
        obligation = receiver.records.get("receipt-obligation", first["message_id"])
        recovered = receiver.reconcile_intake()
        self.assertEqual(recovered["items"][0]["state"], "recipient-intake")
        self.assertEqual(recovered["inference_started"], 0)
        ack = receiver.records.get(
            "intake-ack", admission["context"]["request"]["request_id"]
        )
        self.assertIsNotNone(ack)
        self.assertEqual(
            receiver.records.get("receipt-obligation", first["message_id"]), obligation
        )
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)
        # Receipt ACK proves durable control intake; its foreign projection is
        # deliberately after the write. Observe completion before semantic view.
        for server in self.servers:
            server._threads.join()
        inspected = sender.inspect(client_id="test", send_id=first["send_id"])
        self.assertTrue(inspected["semantic"]["terminal"])
        self.assertEqual(
            sum(
                event["subject"] == "communication-receipt"
                for event in receiver.ledger.events()
            ),
            1,
        )

    def test_expired_committed_intake_recovers_history_without_decrypt_or_egress(self):
        sender, receiver = self.groups
        first, admission = self._fail_ack_after_durable_intake(sender, receiver)
        obligation = receiver.records.get("receipt-obligation", first["message_id"])
        self.fixture.now = obligation["deadline_ms"]
        with (
            patch.object(
                receiver.lane,
                "validate_intake",
                side_effect=AssertionError("expired frame open"),
            ),
            patch.object(
                receiver,
                "inspect_carrier",
                side_effect=AssertionError("expired inspection"),
            ),
            patch.object(
                receiver, "_transmit", side_effect=AssertionError("expired I/O")
            ),
        ):
            recovered = receiver.reconcile_intake()
        self.assertEqual(recovered["items"][0]["state"], "expired")
        receipt = receiver.records.get("receipt", first["message_id"])["receipt"]
        self.assertEqual(
            receipt["payload"]["observed_at_ms"], obligation["observed_at_ms"]
        )
        self.assertEqual(receipt["occurred_at_ms"], self.fixture.now)
        self.assertEqual(
            receiver.records.get("receipt-obligation", first["message_id"]), obligation
        )
        self.assertIsNotNone(
            receiver.records.get(
                "intake-ack", admission["context"]["request"]["request_id"]
            )
        )
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)
        receiver.egress.validate_registered_catalogs()

    def test_receipt_ledger_commit_survives_result_storage_failure(self):
        sender, receiver = self.groups
        original = receiver.records.reserve

        def fail_result(kind, *arguments, **keywords):
            if kind == "receipt":
                raise OSError("synthetic receipt result failure")
            return original(kind, *arguments, **keywords)

        with patch.object(receiver.records, "reserve", side_effect=fail_result):
            first = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="recover stable receipt identity",
            )
        self.assertFalse(first["semantic"]["terminal"])
        before = [
            event
            for event in receiver.ledger.events()
            if event["subject"] == "communication-receipt"
        ]
        self.assertEqual(len(before), 1)
        self.fixture.now += 1
        recovered = receiver.reconcile_intake()
        self.assertEqual(recovered["items"][0]["state"], "recipient-intake")
        after = [
            event
            for event in receiver.ledger.events()
            if event["subject"] == "communication-receipt"
        ]
        self.assertEqual(before, after)
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)

    def test_control_ack_survives_foreign_projection_failure(self):
        sender, receiver = self.groups
        with patch.object(
            sender.communication,
            "record_foreign_receipt",
            side_effect=OSError("synthetic foreign projection failure"),
        ):
            first = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="receipt proof is durably retained",
            )
        self.assertFalse(first["semantic"]["terminal"])
        controls = sender.records.intake_page()["items"]
        self.assertEqual(len(controls), 1)
        admission = controls[0]["admission"]
        self.assertEqual(admission["phase"], "evidence")
        request_id = admission["context"]["request"]["request_id"]
        self.assertIsNotNone(sender.records.get("control-proof", request_id))
        self.assertIsNotNone(sender.records.get("intake-ack", request_id))
        self.assertIsNone(sender.records.get("control-terminal", request_id))
        self.assertEqual(
            receiver.records.get("receipt-terminal", first["message_id"])["state"],
            "recipient-intake",
        )
        recovered = sender.reconcile_intake()
        self.assertEqual(recovered["items"][0]["state"], "receipt-projected")
        self.assertEqual(recovered["inference_started"], 0)
        self.assertTrue(
            sender.inspect(client_id="test", send_id=first["send_id"])["semantic"][
                "terminal"
            ]
        )
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)
        self.assertEqual(sender.page(after=0, limit=10), [])

    def test_lost_control_ack_retries_exact_receipt_without_duplicate_projection(self):
        sender, receiver = self.groups
        with patch.object(
            sender.intake_ingresses["evidence"].inbox,
            "_finalize_retained_intake",
            side_effect=OSError("synthetic control ACK failure"),
        ):
            first = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="retry the same control carrier",
            )
        self.assertFalse(first["semantic"]["terminal"])
        controls = sender.records.intake_page()["items"]
        self.assertEqual(len(controls), 1)
        control = controls[0]["admission"]
        receipt = receiver.records.get("receipt", first["message_id"])
        returned = receiver.reconcile_intake()
        self.assertEqual(returned["items"][0]["state"], "recipient-intake")
        for server in [*self.servers, self.servers[0]]:
            server._threads.join()
        self.assertTrue(
            sender.inspect(client_id="test", send_id=first["send_id"])["semantic"][
                "terminal"
            ]
        )
        self.assertEqual(sender.records.intake_page()["items"][0]["admission"], control)
        self.assertEqual(len(sender.records.intake_page()["items"]), 1)
        self.assertEqual(receiver.records.get("receipt", first["message_id"]), receipt)
        self.assertEqual(
            receiver.reconcile_intake()["items"][0]["state"], "recipient-intake"
        )

    def test_control_ack_failure_retains_closed_receiver_diagnostic(self):
        sender, _receiver = self.groups
        busy = sqlite3.OperationalError("private storage details")
        busy.sqlite_errorcode = sqlite3.SQLITE_BUSY
        for failure, expected in (
            (NativeEgressError("echo_catalog_invalid"), "intake_echo_catalog_invalid"),
            (NativeEgressError("private diagnostic text"), "intake_failure_unknown"),
            (busy, "intake_storage_busy"),
        ):
            with self.subTest(expected=expected):
                inbox = sender.intake_ingresses["evidence"].inbox
                with patch.object(
                    inbox, "_finalize_retained_intake", side_effect=failure
                ):
                    result = self.send_and_settle(
                        sender,
                        client_id="test",
                        send_id=str(uuid.uuid4()),
                        thread_id=str(uuid.uuid4()),
                        text="retain the ACK failure without claiming delivery",
                    )
                self.assertFalse(result["semantic"]["terminal"])
                admission = sender.records.intake_page()["items"][-1]["admission"]
                request_id = admission["context"]["request"]["request_id"]
                self.assertIsNotNone(sender.records.get("control-proof", request_id))
                self.assertIsNone(sender.records.get("intake-ack", request_id))
                self.assertIsNone(sender.records.get("control-terminal", request_id))
                diagnostic = read_diagnostic(
                    inbox.path, "intake-ack-transaction", request_id
                )
                self.assertEqual(diagnostic["code"], expected)
                sidecar = inbox.path.with_name(
                    inbox.path.name + ".transport-diagnostics.sqlite"
                )
                self.assertNotIn(b"private diagnostic text", sidecar.read_bytes())
                self.assertNotIn(b"private storage details", sidecar.read_bytes())

    def test_postcommit_ticket_verification_failure_is_uncertain_not_refused(self):
        sender, receiver = self.groups
        with (
            patch.object(
                receiver,
                "_retained_message_ticket",
                side_effect=ValueError("synthetic retained verification failure"),
            ),
            patch(
                "daimon_matrix.routes.write_diagnostic",
                side_effect=OSError("unavailable diagnostic storage"),
            ),
        ):
            first = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="committed before ticket verification",
            )
        remote = next(
            row
            for row in first["transport"]
            if row["being_ref"] == receiver.lane.being_ref
        )
        self.assertEqual(remote["state"], "pending")
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)
        admission = receiver.records.intake_page()["items"][0]["admission"]
        self.assertIsNone(
            receiver.records.get(
                "intake-ack", admission["context"]["request"]["request_id"]
            )
        )
        self.assertEqual(
            receiver.reconcile_intake()["items"][0]["state"], "recipient-intake"
        )

    def test_another_request_for_same_carrier_preserves_first_ack_time(self):
        from daimon_matrix.sealed import _parse

        sender, receiver = self.groups
        first = self.send_and_settle(
            sender,
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="same carrier, another authenticated request",
        )
        admission = receiver.records.intake_page()["items"][0]["admission"]
        obligation = receiver.records.get("receipt-obligation", first["message_id"])
        self.fixture.now += 1
        provider = sender.providers[
            (receiver.lane.being_ref, receiver.lane.local_embodiment_id)
        ]["message"]
        submission = {
            **admission["context"]["request"]["submission"],
            "attempt_id": str(uuid.uuid4()),
        }
        raw = provider.prepare_submission(submission)
        result = provider.send_prepared(
            raw,
            carrier_binding=sender.egress.binding(
                sender.records.catalog_id, first["send_id"]
            ),
        )
        for server in [*self.servers, self.servers[0]]:
            server._threads.join()
        self.assertEqual(result["outcome"], "recipient-intake")
        self.assertEqual(
            result["intake"]["accepted_at_ms"], admission["received_at_ms"]
        )
        new_id = _parse(raw)["request_id"]
        other = receiver.records.get("intake-admission", new_id)
        self.assertEqual(other["received_at_ms"], self.fixture.now)
        self.assertIsNotNone(receiver.records.get("intake-ack", new_id))
        self.assertEqual(
            receiver.records.get("receipt-obligation", first["message_id"]), obligation
        )
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)

    def test_known_return_ack_survives_terminal_failure_expiry_and_route_removal(self):
        sender, receiver = self.groups
        original = receiver.records.reserve

        def fail_terminal(kind, *arguments, **keywords):
            if kind == "receipt-terminal":
                raise OSError("synthetic completion storage failure")
            return original(kind, *arguments, **keywords)

        with patch.object(receiver.records, "reserve", side_effect=fail_terminal):
            first = self.send_and_settle(
                sender,
                client_id="test",
                send_id=str(uuid.uuid4()),
                thread_id=str(uuid.uuid4()),
                text="observed return survives expiry",
            )
        self.assertTrue(first["semantic"]["terminal"])
        self.assertIsNone(receiver.records.get("receipt-terminal", first["message_id"]))
        obligation = receiver.records.get("receipt-obligation", first["message_id"])
        self.fixture.now = obligation["deadline_ms"]
        receiver.providers.clear()
        with patch.object(
            receiver, "_transmit", side_effect=AssertionError("historical I/O")
        ):
            recovered = receiver.reconcile_intake()
        self.assertEqual(recovered["items"][0]["state"], "recipient-intake")
        self.assertEqual(
            receiver.records.get("receipt-terminal", first["message_id"])["state"],
            "recipient-intake",
        )

    def test_staged_http_rejects_invalid_signed_receipt_before_control_commit(self):
        import hashlib

        from daimon_matrix.weave import create_event

        sender, receiver = self.groups
        first = self.send_and_settle(
            sender,
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="closed receipt format before admission",
        )
        original = receiver.records.get("receipt", first["message_id"])
        baseline = sender.records.intake_page()["items"]
        for index, (extra, parents) in enumerate(
            (
                ({"unexpected": True}, []),
                ({}, [first["message_id"]]),
            ),
            start=1,
        ):
            with self.subTest(extra=bool(extra), foreign_parent=bool(parents)):
                old = original["receipt"]
                receipt = create_event(
                    authority=receiver.lane._active(receiver.lane.being_ref),
                    origin=receiver.ledger.local_origin,
                    sequence=old["sequence"] + index,
                    previous_event_id=old["event_id"],
                    causal_parents=parents,
                    event_id=str(uuid.uuid4()),
                    kind=old["kind"],
                    subject=old["subject"],
                    payload={**old["payload"], **extra},
                    signer=receiver.signer,
                    sensitivity=old["sensitivity"],
                    occurred_at_ms=old["occurred_at_ms"],
                )
                document = {
                    **original,
                    "receipt": receipt,
                    "receipt_hash": hashlib.sha256(
                        canonical_bytes(receipt)
                    ).hexdigest(),
                }
                raw = canonical_bytes(document)
                identifier = receipt["event_id"]
                operation = receiver.records.admit(
                    identifier,
                    raw,
                    path_id="tribe-receipt-request",
                    projection={
                        "event_id": identifier,
                        "event_digest": receipt["content_hash"],
                        "sender": receiver.lane.being_ref,
                        "recipients": [sender.lane.being_ref],
                        "thread_id": first["thread_id"],
                        "kind": "authorization-control",
                        "reply_to": None,
                        "content": {"stage": "semantic-receipt"},
                    },
                    deadline_ms=self.fixture.now + 60_000,
                    authority_head=receiver.ledger.local_origin["body_ref"],
                )
                receiver._transmit(
                    raw,
                    {
                        "being_ref": sender.lane.being_ref,
                        "embodiment_id": sender.lane.local_embodiment_id,
                    },
                    operation,
                    receipt=True,
                )
                for server in [*self.servers, self.servers[0]]:
                    server._threads.join()
                self.assertEqual(sender.records.intake_page()["items"], baseline)
                request_id = str(
                    uuid.uuid5(
                        uuid.UUID(identifier),
                        f"tribe-transport/v1:{sender.lane.being_ref}:{sender.lane.local_embodiment_id}",
                    )
                )
                proof = receiver.records.transport_result(request_id)
                self.assertEqual(proof["result"]["outcome"], "refused")
                self.assertEqual(len(receiver.page(after=0, limit=10)), 1)

    def test_real_http_intake_receipts_reply_and_exact_retry(self):
        sender, receiver = self.groups
        send_id, thread_id = str(uuid.uuid4()), str(uuid.uuid4())
        first = self.send_and_settle(
            sender,
            client_id="test",
            send_id=send_id,
            thread_id=thread_id,
            text="one group message",
        )
        self.assertTrue(first["semantic"]["terminal"])
        members = {row["being_ref"]: row for row in first["members"]}
        own = members[sender.lane.being_ref]
        remote = members[receiver.lane.being_ref]
        self.assertEqual(own["receiving_copy"], "unknown")
        self.assertEqual(len(own["author_retained_leg_ids"]), 1)
        self.assertEqual(remote["receiving_copy"], "proved")
        self.assertEqual(len(remote["receiving_leg_ids"]), 1)
        self.assertEqual(remote["author_retained_leg_ids"], [])
        remote_transport = [
            leg for leg in first["transport"] if leg["state"] != "author-retained"
        ]
        self.assertEqual(
            [leg["state"] for leg in remote_transport], ["recipient-intake"]
        )
        self.assertTrue(remote_transport[0]["response_sha256"])
        for group in self.groups:
            self.assertFalse(
                any(
                    "El transporte rechazó" in request["text"]
                    for request in group.egress._transport.requests
                )
            )
        items = receiver.page(after=0, limit=10)
        self.assertEqual(len(items), 1)
        self.assertEqual(
            items[0]["message"]["payload"]["body"]["text"], "one group message"
        )
        self.fixture.now += 1
        with patch.object(
            sender.lane, "snapshot", side_effect=AssertionError("resolved")
        ):
            retry = self.send_and_settle(
                sender,
                client_id="test",
                send_id=send_id,
                thread_id=thread_id,
                text="one group message",
            )
        self.assertEqual(retry, first)
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)
        inspected = sender.inspect(client_id="test", send_id=send_id)
        self.assertEqual(inspected, first)
        reply = self.send_and_settle(
            receiver,
            client_id="reply",
            send_id=str(uuid.uuid4()),
            thread_id=thread_id,
            text="connected reply",
            response_to=(receiver, first["message_id"]),
        )
        self.assertTrue(reply["semantic"]["terminal"])
        self.assertEqual(
            [
                leg["state"]
                for leg in reply["transport"]
                if leg["state"] != "author-retained"
            ],
            ["recipient-intake"],
        )
        for group in self.groups:
            self.assertFalse(
                any(
                    "El transporte rechazó" in request["text"]
                    for request in group.egress._transport.requests
                )
            )
        received = sender.page(after=0, limit=10)[0]["message"]
        self.assertEqual(
            received["payload"]["body"]["response_context"]["message_id"],
            first["message_id"],
        )
        # One visible speech obligation, irrespective of repeated HTTP copies.
        messages = [
            request
            for request in sender.egress._transport.requests
            if "one group message" in request["text"]
        ]
        self.assertEqual(len(messages), 1)
        sender.egress.validate_registered_catalogs()
        receiver.egress.validate_registered_catalogs()
        self.fixture.now += 60_000
        with patch.object(
            sender, "_transmit", side_effect=AssertionError("expired I/O")
        ):
            expired = self.send_and_settle(
                sender,
                client_id="test",
                send_id=send_id,
                thread_id=thread_id,
                text="one group message",
            )
        self.assertTrue(expired["carrier"]["expired"])
        self.assertEqual(expired["semantic"], first["semantic"])
        self.assertEqual(sender.inspect(client_id="test", send_id=send_id), expired)

    def test_route_removal_preserves_recorded_ack_and_signed_receipt(self):
        sender, receiver = self.groups
        send_id = str(uuid.uuid4())
        first = self.send_and_settle(
            sender,
            client_id="test",
            send_id=send_id,
            thread_id=str(uuid.uuid4()),
            text="recorded receiving proof",
        )
        sender.providers.clear()
        with patch.object(sender, "_transmit", side_effect=AssertionError("read I/O")):
            retained = sender.inspect(client_id="test", send_id=send_id)
        remote = next(
            row
            for row in retained["transport"]
            if row["being_ref"] == receiver.lane.being_ref
        )
        self.assertEqual(remote["state"], "recipient-intake")
        self.assertEqual(remote["attempt_state"], "recipient-intake")
        self.assertEqual(remote["current_route"], "unavailable")
        self.assertTrue(remote["response_sha256"])
        self.assertEqual(retained["semantic"], first["semantic"])
        self.assertEqual(retained["members"], first["members"])

    def test_late_receipt_improves_unknown_after_expiry_without_retransmission(self):
        sender, receiver = self.groups
        request = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="receipt return is unavailable",
        )
        with patch.object(receiver, "_transmit"):
            first = self.send_and_settle(sender, **request)
        remote = next(
            row
            for row in first["transport"]
            if row["being_ref"] == receiver.lane.being_ref
        )
        self.assertEqual(remote["state"], "recipient-intake")
        self.assertFalse(first["semantic"]["terminal"])
        self.assertTrue(all(m["receiving_copy"] == "unknown" for m in first["members"]))
        self.fixture.now += 60_000
        with patch.object(
            sender, "_transmit", side_effect=AssertionError("expired I/O")
        ):
            expired = self.send_and_settle(sender, **request)
            self.assertTrue(expired["carrier"]["expired"])
            self.assertEqual(expired["semantic"], first["semantic"])
            receipt = receiver.records.get("receipt", first["message_id"])
            sender.receive_evidence(canonical_bytes(receipt))
            late = self.send_and_settle(sender, **request)
        self.assertTrue(late["semantic"]["terminal"])
        self.assertTrue(late["carrier"]["expired"])
        self.assertEqual(late["audience"], first["audience"])
        self.assertEqual(late["message_id"], first["message_id"])
        member = next(
            m for m in late["members"] if m["being_ref"] == receiver.lane.being_ref
        )
        self.assertEqual(member["receiving_copy"], "proved")
        self.assertEqual(len(receiver.page(after=0, limit=10)), 1)

    def test_expired_unroutable_leg_is_not_a_semantic_nondelivery_receipt(self):
        sender, receiver = self.groups
        sender.providers.clear()
        request = dict(
            client_id="test",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="offline route",
        )
        first = self.send_and_settle(sender, **request)
        self.fixture.now += 60_000
        with patch.object(
            sender, "_transmit", side_effect=AssertionError("expired I/O")
        ):
            expired = self.send_and_settle(sender, **request)
        self.assertEqual(expired["semantic"], first["semantic"])
        self.assertFalse(expired["semantic"]["terminal"])
        member = next(
            m for m in expired["members"] if m["being_ref"] == receiver.lane.being_ref
        )
        self.assertEqual(member["receiving_copy"], "unknown")
        remote = next(
            t for t in expired["transport"] if t["being_ref"] == receiver.lane.being_ref
        )
        self.assertEqual(remote["attempt_state"], "not-attempted")
        self.assertEqual(remote["current_route"], "unavailable")
        self.assertEqual(receiver.page(after=0, limit=10), [])

    def test_persistence_failure_cannot_sign_receipt(self):
        prepared = self.fixture.sender_lane.prepare(
            text="not stored",
            request_id=str(uuid.uuid4()),
            tribe_ref=self.fixture.tribe_ref,
        )
        receiver = self.fixture.receiver_lane
        with (
            patch.object(receiver.records, "received", side_effect=OSError("disk")),
            patch.object(receiver, "_author_receipt") as author,
            self.assertRaises(OSError),
        ):
            receiver.intake(prepared["payload"])
        author.assert_not_called()

    def test_interrupted_visibility_admission_does_not_strand_native_carrier(self):
        sender = self.groups[0]
        request = {
            "client_id": "test",
            "send_id": str(uuid.uuid4()),
            "thread_id": str(uuid.uuid4()),
            "text": "recover the exact group operation",
        }
        with (
            patch.object(sender.egress, "admit_in_transaction", side_effect=OSError),
            self.assertRaises(OSError),
        ):
            self.send_and_settle(sender, **request)
        self.assertIsNone(sender.records.get("native", request["send_id"]))
        sender.egress.validate_registered_catalogs()
        result = self.send_and_settle(sender, **request)
        self.assertTrue(result["semantic"]["terminal"])
        sender.egress.validate_registered_catalogs()

    def test_restart_uses_byte_identical_frozen_envelope(self):
        lane = self.fixture.sender_lane
        params = dict(
            text="durable",
            request_id=str(uuid.uuid4()),
            tribe_ref=self.fixture.tribe_ref,
        )
        original = lane.prepare(**params)
        restarted = self.fixture.lane_for(
            "founder",
            self.fixture.founder_ledger,
            self.fixture.sender_custody,
            self.fixture.journey.store,
        )
        self.fixture.now += 100
        with patch.object(
            restarted, "snapshot", side_effect=AssertionError("resolved")
        ):
            self.assertEqual(
                canonical_bytes(restarted.prepare(**params)), canonical_bytes(original)
            )

    def test_group_can_be_provisioned_from_its_founder_before_any_invitation(self):
        import copy

        from daimon_matrix.messaging_config import (
            MessagingConfigError,
            read_publication,
            validate_shape,
        )

        runtime, app, view = GroupRuntimeTests._signed_group_application(
            self, record_key_check=False, founder_only=True
        )
        document, _ = read_publication(runtime, app)
        import json

        import jsonschema

        public_schema = json.loads(
            (
                Path(__file__).resolve().parents[1]
                / "schemas/messaging/v3/application.schema.json"
            ).read_text()
        )
        jsonschema.Draft202012Validator(public_schema).validate(document)
        self.assertEqual(len(document["authorities"]), 1)
        self.assertEqual(len(document["roster"]), 1)
        self.assertEqual(
            document["roster"][0]["being_ref"], self.fixture.founder.state.being_ref
        )
        self.assertEqual(
            [e["kind"] for e in document["relationship_events"]],
            ["matrix/tribe-declaration"],
        )
        self.assertEqual(set(view.service.messaging.channels), {"tribe"})
        for field in ("authorities", "roster"):
            invalid = copy.deepcopy(document)
            invalid[field] = []
            with self.assertRaises(MessagingConfigError):
                validate_shape(invalid)

    def test_group_only_application_uses_supported_signed_provisioning(self):
        GroupRuntimeTests._signed_group_application(self)

    def _signed_group_application(
        self, *, record_key_check=True, application_directory=None, founder_only=False
    ):
        import hashlib

        from daimon_matrix.messaging_config import (
            APPLICATION_SCHEMA_V3,
            GROUP_STORE_NAMES,
            load_application,
            validate_shape,
        )
        from daimon_matrix.operator_messaging import prepare
        from daimon_matrix.relationship_store import (
            RelationshipServiceContext,
            RelationshipStore,
        )
        from tests.test_messaging_runtime import loaded, public_document

        fixture = self.fixture
        _runtime_fixture, runtime, _reads = loaded(
            self, fixture.founder, clock=lambda: fixture.now
        )
        if getattr(self, "with_receiving_controller", False):
            from daimon_matrix.local_api import create_capability

            controller = create_capability(
                b"o" * 32,
                client_id=f"client:host:{runtime.service.runtime_label}:receiving-controller",
                methods=["runtime.reader-selection"],
                not_before_ms=fixture.now - 1,
                not_after_ms=fixture.now + 60_000,
            )
            # Explicit trusted owner composition. Signed optional-role issuance
            # and loader validation are qualified by the successor fixtures.
            runtime = replace(
                runtime,
                service=replace(
                    runtime.service,
                    capabilities={
                        **runtime.service.capabilities,
                        controller.capability_id: controller,
                    },
                ),
            )
        relationships = RelationshipStore(
            runtime.state_root / "relationships.sqlite",
            authority_resolver=fixture.sender_lane.authority_resolver,
        )
        selected_events = [fixture.declaration] if founder_only else fixture.events
        for event in selected_events:
            relationships.ingest(event)
        runtime.service.communication.upgrade_receipts_v2()
        runtime.service.communication.upgrade_legs_v3()
        runtime = replace(
            runtime,
            service=replace(
                runtime.service,
                relationships=RelationshipServiceContext(
                    relationships,
                    fixture.journey.card_verifier,
                    fixture.sender_lane.authority_resolver,
                ),
            ),
        )
        port = 48765
        sources, roster = {}, []
        directory = runtime.state_root.parent
        identities = (
            (fixture.founder,) if founder_only else (fixture.founder, fixture.member)
        )
        for index, identity in enumerate(identities):
            path = directory / f"group-body-{index}.key"
            path.write_bytes(bytes([index + 1]) * 32)
            path.chmod(0o600)
            sources[path.name] = path
            roster.append(
                {
                    "being_ref": identity.state.being_ref,
                    "embodiment_id": identity.origin["embodiment_id"],
                    "body_ref": identity.origin["body_ref"],
                    "route": {
                        "provider_ref": f"body-{index}",
                        "route_ref": f"body-{index}",
                        "key_ref": f"body-{index}",
                        "endpoint": (
                            f"http://127.0.0.1:{port + index}/dm-messaging/v1/message"
                        ),
                        "secret_file": path.name,
                        "secret_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    },
                }
            )
        spec = {
            "schema": APPLICATION_SCHEMA_V3,
            "listen": {"host": "127.0.0.1", "port": port},
            "authorities": [
                public_document(identity, "founder" if index == 0 else "member")
                for index, identity in enumerate(identities)
            ],
            "relationship_events": selected_events,
            "relationship_mode": {
                "mode": "shared",
                "runtime_id": runtime.service.runtime_id,
                "state_root": str(runtime.state_root),
                "store_filename": relationships.path.name,
            },
            "tribe": {
                "channel_id": "tribe",
                "policy": {
                    "tribe_ref": fixture.tribe_ref,
                    "membership_ref": fixture.declaration["event_id"],
                    "classification": "shareable",
                    "max_ttl_ms": 60000,
                },
            },
            "intake": roster[0]["route"],
            "roster": roster,
            "stores": {name: name + ".sqlite" for name in GROUP_STORE_NAMES},
        }
        validate_shape(spec, specification=True)
        app = application_directory or directory / "group-application"
        prepare(runtime, app, spec, secret_sources=sources)
        view = load_application(runtime, app)
        self.assertEqual(set(view.service.messaging.channels), {"tribe"})
        self.assertIsInstance(view.service.messaging.channels["tribe"], GroupMessaging)
        self.assertIs(
            view.service._messaging_context(startup=True), view.service.messaging
        )
        self.assertNotIn("incoming", spec)
        self.assertNotIn("outgoing", spec)
        import sqlite3

        group = view.service.messaging.channels["tribe"]
        self.assertEqual(
            group.controlled_readers,
            bool(getattr(self, "with_receiving_controller", False)),
        )
        from daimon_matrix.chat_host import application_view
        from daimon_matrix.operator_capabilities import STATUS_OBSERVER_METHODS
        from daimon_matrix.service import MESSAGING_METHODS

        def visibility_for_group(context):
            for identity in identities:
                ref = identity.state.being_ref
                self.assertEqual(
                    context.authorities[ref], relationships.authority_resolver(ref)
                )
            return runtime.egress

        with patch(
            "daimon_matrix.chat_host._visibility_factory",
            return_value=visibility_for_group,
        ):
            hosted = application_view(runtime, app, directory / "visibility.json")
        status = [
            cap
            for cap in hosted.service.capabilities.values()
            if cap.client_id == f"client:host:{runtime.service.runtime_label}:status"
        ]
        self.assertEqual(len(status), 1)
        self.assertEqual(set(status[0].methods), STATUS_OBSERVER_METHODS)
        if group.controlled_readers:
            self.assertIs(view.service.receiving.channels["tribe"], group)
            state = group.egress.reader_snapshot(
                "tribe", deadline_ns=time.monotonic_ns() + 1_000_000_000
            )
            self.assertEqual(state["phase"], "unselected")
            self.assertEqual(state["readers"], [])
            self.assertTrue(
                hosted.service.messaging.channels["tribe"].controlled_readers
            )
            self.assertEqual(
                hosted.service.receiving.capability_id, controller.capability_id
            )
            for key, selected in hosted.service.capabilities.items():
                if key == controller.capability_id:
                    continue
                if (
                    selected.client_id
                    == f"client:host:{runtime.service.runtime_label}:status"
                ):
                    self.assertLessEqual(set(selected.methods), STATUS_OBSERVER_METHODS)
                else:
                    self.assertLessEqual(set(selected.methods), MESSAGING_METHODS)
        else:
            self.assertIsNone(view.service.receiving)
            self.assertIsNone(hosted.service.receiving)
            for cap in hosted.service.capabilities.values():
                if cap is not status[0]:
                    self.assertLessEqual(set(cap.methods), MESSAGING_METHODS)
        if not record_key_check:
            return runtime, app, view
        request_id, moved_id = str(uuid.uuid4()), str(uuid.uuid4())
        document = {"client_id": "test", "text": "signed record"}
        group.records.reserve("request", request_id, document, lambda: document)
        with closing(sqlite3.connect(group.records.path)) as database, database:
            database.execute(
                "UPDATE tribe_records SET record_id=? WHERE record_id=?",
                (moved_id, request_id),
            )
        with self.assertRaisesRegex(ValueError, "messaging_binding_rejected"):
            group.records.get("request", moved_id)
        return runtime, app, view


class DurableIntakeStoreTests(unittest.TestCase):
    """Exercise local transaction boundaries without a live body or transport."""

    def setUp(self):
        import tempfile

        from daimon_matrix.messaging_store import TribeRecordStore

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.now = 1000
        self.records = TribeRecordStore(
            Path(temporary.name) / "intake.sqlite", clock=lambda: self.now
        )
        self.message = {"event_id": str(uuid.uuid4()), "content_hash": "1" * 64}
        self.resolution = {"event_id": str(uuid.uuid4()), "content_hash": "2" * 64}
        self.request_id = str(uuid.uuid4())
        self.admission = {"request": {"expires_at_ms": 2000}, "request_hash": "3" * 64}

    def commit(self, **changes):
        def obligation(first, legacy):
            self.assertFalse(legacy)
            return {"observed_at_ms": first, "deadline_ms": first + 60_000}

        arguments = {
            "request_id": self.request_id,
            "admission": self.admission,
            "message": self.message,
            "resolution": self.resolution,
            "acceptance": lambda now: None,
            "obligation": obligation,
            "max_pending": 1,
        }
        arguments.update(changes)
        return self.records.commit_intake(**arguments)

    def test_exact_retry_preserves_first_commit_and_obligation(self):
        first = self.commit()
        obligation = self.records.get("receipt-obligation", self.message["event_id"])
        self.now = 90_000
        with patch.object(
            self.records, "_reserve_in_transaction", side_effect=AssertionError
        ):
            replay = self.commit()
        self.assertEqual(first, replay)
        self.assertEqual(first["received_at_ms"], 1000)
        self.assertEqual(
            self.records.get("receipt-obligation", self.message["event_id"]), obligation
        )
        self.assertEqual(obligation["deadline_ms"], 61_000)

    def test_expiry_without_retained_terminal_does_not_release_capacity(self):
        from daimon_matrix.messaging_store import TribeControlCapacityError

        self.commit()
        self.now = 90_000
        other = {"event_id": str(uuid.uuid4()), "content_hash": "4" * 64}
        request = str(uuid.uuid4())
        with self.assertRaises(TribeControlCapacityError):
            self.commit(request_id=request, message=other)
        self.assertIsNone(self.records.get("inbox", other["event_id"]))
        self.assertIsNone(self.records.get("intake-admission", request))

    def test_failure_after_readable_insert_rolls_back_all_three_records(self):
        reserve = self.records._reserve_in_transaction

        def fail_admission(database, kind, identifier, digest, factory):
            if kind == "intake-admission":
                raise OSError("synthetic storage failure")
            return reserve(database, kind, identifier, digest, factory)

        with (
            patch.object(
                self.records, "_reserve_in_transaction", side_effect=fail_admission
            ),
            self.assertRaises(OSError),
        ):
            self.commit()
        for kind, identifier in (
            ("inbox", self.message["event_id"]),
            ("receipt-obligation", self.message["event_id"]),
            ("intake-admission", self.request_id),
        ):
            self.assertIsNone(self.records.get(kind, identifier))
        self.assertEqual(self.commit()["received_at_ms"], self.now)

    def test_commit_boundary_rechecks_authorization_before_any_record(self):
        def revoked(now):
            self.assertEqual(now, self.now)
            raise ValueError("synthetic revoked authority")

        with self.assertRaisesRegex(ValueError, "revoked authority"):
            self.commit(acceptance=revoked)
        self.assertIsNone(self.records.get("inbox", self.message["event_id"]))
        self.assertIsNone(
            self.records.get("receipt-obligation", self.message["event_id"])
        )
        self.assertIsNone(self.records.get("intake-admission", self.request_id))

    def test_changed_request_bytes_do_not_replace_committed_intake(self):
        first = self.commit()
        with self.assertRaisesRegex(ValueError, "tribe_record_request_conflict"):
            self.commit(admission={**self.admission, "request_hash": "5" * 64})
        self.assertEqual(self.records.get("intake-admission", self.request_id), first)

    def test_control_reserve_is_available_when_message_pool_is_full(self):
        from daimon_matrix.messaging_store import TribeControlCapacityError

        self.commit()
        identifier = str(uuid.uuid4())
        proof = {"receipt": "synthetic"}
        admission = {"phase": "evidence", "control_sha256": "4" * 64}
        accepted = self.records.commit_control(
            request_id=identifier,
            admission=admission,
            proof=proof,
            acceptance=lambda now: None,
            max_pending=1,
        )
        self.assertEqual(accepted["received_at_ms"], self.now)
        with self.assertRaises(TribeControlCapacityError):
            self.records.commit_control(
                request_id=str(uuid.uuid4()),
                admission=admission,
                proof=proof,
                acceptance=lambda now: None,
                max_pending=1,
            )

    def test_unrelated_completion_cannot_release_capacity(self):
        from daimon_matrix.canonical import b64url
        from daimon_matrix.messaging_store import TribeControlCapacityError

        self.commit()
        false_ack = {
            "admission_sha256": "0" * 64,
            "response": b64url(
                canonical_bytes({"status": "accepted", "outcome": "recipient-intake"})
            ),
        }
        self.records.reserve(
            "intake-ack", self.request_id, false_ack, lambda: false_ack
        )
        with self.assertRaises(TribeControlCapacityError):
            self.commit(
                request_id=str(uuid.uuid4()), message={"event_id": str(uuid.uuid4())}
            )

    def test_forged_completion_with_matching_hash_cannot_release_capacity(self):
        import hashlib
        import hmac
        import sqlite3

        from daimon_matrix.canonical import b64url

        key = b"synthetic completion verification key"

        def sign(value):
            return {"mac": hmac.digest(key, canonical_bytes(value), "sha256").hex()}

        def verify(value, signature):
            if not hmac.compare_digest(sign(value)["mac"], signature["mac"]):
                raise ValueError("synthetic completion signature invalid")

        self.records.sign, self.records.verify = sign, verify
        admission = self.commit()
        document = {
            "admission_sha256": hashlib.sha256(canonical_bytes(admission)).hexdigest(),
            "response": b64url(
                canonical_bytes({"status": "accepted", "outcome": "recipient-intake"})
            ),
        }
        self.records.reserve("intake-ack", self.request_id, document, lambda: document)
        # Preserve the signed binding while replacing both plaintext and its
        # untrusted checksum. Only signature validation detects this substitution.
        changed = {**document, "extra": True}
        raw = canonical_bytes(changed)
        with closing(sqlite3.connect(self.records.path)) as database, database:
            database.execute(
                "UPDATE tribe_records SET document=?,document_hash=? "
                "WHERE kind='intake-ack' AND record_id=?",
                (raw, hashlib.sha256(raw).hexdigest(), self.request_id),
            )
        with self.assertRaisesRegex(ValueError, "completion signature invalid"):
            self.commit(
                request_id=str(uuid.uuid4()), message={"event_id": str(uuid.uuid4())}
            )

    def test_scan_budget_precedes_large_admission_decode(self):
        import time

        self.commit()
        with patch.object(
            self.records, "_checked", side_effect=AssertionError("unbudgeted decode")
        ):
            limited = self.records.intake_page(max_bytes=1)
            expired = self.records.intake_page(deadline_ns=time.monotonic_ns() - 1)
        for page in (limited, expired):
            self.assertEqual(page["items"], [])
            self.assertTrue(page["has_more"])
            self.assertEqual(page["next_after"], 0)

    def test_concurrent_duplicates_share_one_durable_first_observation(self):
        import sqlite3
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=3) as workers:
            values = list(workers.map(lambda _: self.commit(), range(3)))
        self.assertTrue(all(value == values[0] for value in values))
        with closing(sqlite3.connect(self.records.path)) as database:
            self.assertEqual(
                database.execute("SELECT count(*) FROM tribe_records").fetchone()[0], 3
            )


if __name__ == "__main__":
    unittest.main()
