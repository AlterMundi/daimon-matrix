#!/usr/bin/env python3
"""Tribe membership v2 (specs/tribe-membership.md).

- a receiver that never saw a being recognizes it from a founder-pair admission;
- admissions not signed by the founder pair and removals not signed by the
  steward alone are refused; a steward removal is adopted by every receiver;
- a tribe message is delivered to the being's home and routed inside it;
- a being in two tribes keeps independent rosters and delivery;
- rebuilding a group application keeps every message (archive, no loss).
"""

from __future__ import annotations

import contextlib
import copy
import http.server
import json
import os
import stat
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from daimon_core.canonical import b64url, domain_bytes
from daimon_core.identity import ed25519_public
from daimon_matrix.authority_epochs import (
    create_embodiment_enrollment,
    create_embodiment_retirement,
)
from daimon_matrix.identity import (
    create_embodiment_credential,
    create_incarnation_authorization,
    create_revocation,
    create_synthetic_genesis_in_process,
    verify_genesis,
    verify_successor,
    x25519_public,
)
from daimon_matrix.mailbox import (
    INTAKE_PATH,
    ArchivedHistory,
    IntakeServer,
    LaneDirectory,
    Mailbox,
    MailboxChannel,
    MailboxError,
    MailboxHost,
    Outbox,
    archive_group_history,
    bind_address,
    seal,
    seed_signer,
    text_payload,
)
from daimon_matrix.tribe_membership import (
    MembershipError,
    MembershipRegistry,
    co_sign,
    credential_body,
    sign_admission,
    sign_policy,
    sign_removal,
    steward_kid,
    with_steward,
)
from daimon_matrix.weave import BeingManifest, RootAuthority
from tests.test_dm022_ledger import NOW, seed, transport

AUTHORITY_SCHEMA = "dm.operator.authority/v1"
OUR_TRIBE = "dm:tribe:v1:our-tribe"
OTHER_TRIBE = "dm:tribe:v1:other-tribe"


class Being:
    """A root-bound being with active bodies, built like the ledger fixture."""

    def __init__(self, name: str, bodies: tuple[str, ...]) -> None:
        roots = [seed(f"{name}-root-{i}") for i in range(3)]
        recovery = [seed(f"{name}-recovery-{i}") for i in range(3)]
        self.name = name
        self.genesis = create_synthetic_genesis_in_process(
            roots, 2, recovery, 2, created_at_ms=NOW - 1_000, nonce=seed(name)
        )
        state = verify_genesis(self.genesis)
        self.seeds: dict[str, bytes] = {}
        credentials: dict[str, Any] = {}
        incarnations: dict[str, Any] = {}
        rows = []
        for label in bodies:
            credential, incarnation, row = self._body(state, roots, label)
            credentials[credential["artifact_id"]] = credential
            incarnations[incarnation["artifact_id"]] = incarnation
            rows.append(row)
        rows.sort(key=lambda row: (row["embodiment_id"], row["incarnation_id"]))
        manifest = BeingManifest.from_value(
            {
                "schema": "being-manifest/v2",
                "being_ref": state.being_ref,
                "control_head": state.head,
                "history_binding_id": None,
                "revision": 1,
                "embodiments": rows,
            }
        )
        self.authority = RootAuthority(manifest, state, credentials, incarnations)
        self.ref = state.being_ref
        self.bodies = sorted(self.seeds)
        self._roots = roots
        self._controls = [self.genesis]
        self._history: list[dict[str, Any]] = []

    def _body(self, state: Any, roots: list[bytes], label: str) -> tuple[Any, Any, Any]:
        name = self.name
        signing = seed(f"{name}-{label}-signing")
        embodiment_id = f"embodiment:{name}-{label}"
        credential = create_embodiment_credential(
            state,
            roots,
            signing,
            x25519_public(seed(f"{name}-{label}-encryption")),
            embodiment_id=embodiment_id,
            body_ref=f"cluster:{label}:{name}",
            purposes=["dm.we", "messages"],
            valid_from_ms=NOW - 100,
            valid_until_ms=NOW + 100_000,
            transport_principals=[
                transport(f"{name}-{label}", f"{name}@{label}")
                | {"scheme": "dm-peer-v1"}
            ],
        )
        incarnation = create_incarnation_authorization(
            credential,
            signing,
            incarnation_id=f"incarnation:{name}-{label}:0",
            incarnation_sequence=0,
            started_at_ms=NOW - 10,
        )
        self.seeds[embodiment_id] = signing
        row = {
            "body_ref": f"cluster:{label}:{name}",
            "embodiment_credential_id": credential["artifact_id"],
            "embodiment_id": embodiment_id,
            "incarnation_authorization_id": incarnation["artifact_id"],
            "incarnation_id": f"incarnation:{name}-{label}:0",
            "status": "active",
        }
        return credential, incarnation, row

    def enroll(self, label: str) -> None:
        """Add one body with an enrollment signed by the being's roots."""
        before = self.authority
        previous = self.publication()["document"]
        del previous["schema"]
        credential, incarnation, row = self._body(before.state, self._roots, label)
        value = copy.deepcopy(dict(before.manifest.value))
        value["revision"] += 1
        value["embodiments"].append(row)
        value["embodiments"].sort(
            key=lambda each: (each["embodiment_id"], each["incarnation_id"])
        )
        self.authority = RootAuthority(
            BeingManifest.from_value(value),
            before.state,
            {**before.credentials, credential["artifact_id"]: credential},
            {**before.incarnations, incarnation["artifact_id"]: incarnation},
        )
        transition = create_embodiment_enrollment(
            before.manifest,
            self.authority.manifest,
            request_id="dm:embodiment-request:v1:" + b64url(seed(f"{label}-request")),
            body_ref=row["body_ref"],
            embodiment_id=row["embodiment_id"],
            incarnation_id=row["incarnation_id"],
            embodiment_credential_id=row["embodiment_credential_id"],
            incarnation_authorization_id=row["incarnation_authorization_id"],
            principal_id=credential["body"]["transport_principals"][0]["principal_id"],
            root_seeds=self._roots,
            issued_at_ms=NOW,
        )
        self._history.append({**previous, "successor": transition})
        self.bodies = sorted(self.seeds)

    def retire(self, embodiment_id: str) -> None:
        """Retire one body with a revocation signed by the being's roots."""
        before = self.authority
        previous = self.publication()["document"]
        del previous["schema"]
        control = create_revocation(
            before.state,
            self._roots,
            embodiment_id=embodiment_id,
            revocation_generation=len(self._controls),
            cutoff_incarnation_sequence=0,
        )
        state = verify_successor(control, before.state)
        value = copy.deepcopy(dict(before.manifest.value))
        value.update(control_head=state.head, revision=value["revision"] + 1)
        for row in value["embodiments"]:
            if row["embodiment_id"] == embodiment_id:
                row["status"] = "retired"
        self.authority = RootAuthority(
            BeingManifest.from_value(value),
            state,
            before.credentials,
            before.incarnations,
        )
        transition = create_embodiment_retirement(
            before.manifest,
            self.authority.manifest,
            revocations=[control],
            root_seeds=self._roots,
            issued_at_ms=NOW,
        )
        self._history.append({**previous, "successor": transition})
        self._controls.append(control)

    def publication(self) -> dict[str, Any]:
        authority = self.authority
        return {
            "document": {
                "schema": AUTHORITY_SCHEMA,
                "control_artifacts": list(self._controls),
                "control_head": authority.state.head,
                "manifest": authority.manifest.value,
                "credentials": list(authority.credentials.values()),
                "incarnations": list(authority.incarnations.values()),
            },
            "history": list(self._history),
        }

    def signer(self, index: int = 0) -> Any:
        return seed_signer(self.seeds[self.bodies[index]])

    def public(self, index: int = 0) -> bytes:
        return ed25519_public(self.seeds[self.bodies[index]])

    def binding(self, address: str, index: int = 0) -> dict[str, Any]:
        return bind_address(
            signer=self.signer(index),
            address=address,
            being_ref=self.ref,
            mailbox_key=self.public(index),
        )


class Lane:
    """What a receiver trusts already. It has no group snapshot to read."""

    def __init__(self, *beings: Being) -> None:
        self.known = {being.ref: being.authority for being in beings}

    def _active(self, being_ref: str) -> Any:
        return self.known[being_ref]

    def snapshot(self, tribe_ref: str, at_ms: int) -> Any:
        raise AssertionError("membership must not read the legacy group snapshot")


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.steward_seed = seed("steward-steward")
        self.steward = seed_signer(self.steward_seed)
        self.steward_public = ed25519_public(self.steward_seed)
        self.founder = Being("founder", ("alpha", "beta"))
        self.member = Being("bob", ("beta",))
        self.newcomer = Being("carol", ("gamma",))
        self.policy = sign_policy(
            tribe_ref=OUR_TRIBE,
            steward=self.steward,
            steward_public=self.steward_public,
            co_signer_being_ref=self.founder.ref,
            co_signer=(self.founder.bodies[0], self.founder.signer()),
            issued_at_ms=NOW,
        )
        self.other_policy = sign_policy(
            tribe_ref=OTHER_TRIBE,
            steward=self.steward,
            steward_public=self.steward_public,
            issued_at_ms=NOW,
        )
        self.counter = 0

    def admit(
        self,
        being: Being,
        home: str,
        *,
        tribe: str = OUR_TRIBE,
        endpoint: str | None = None,
        steward: Any = None,
        steward_public: bytes | None = None,
        co_signer: Any = "founder",
    ) -> dict[str, Any]:
        if co_signer == "founder":
            co_signer = (
                (self.founder.bodies[0], self.founder.signer())
                if tribe == OUR_TRIBE
                else None
            )
        return sign_admission(
            tribe_ref=tribe,
            being_ref=being.ref,
            authority_manifest_hash=being.authority.manifest.digest,
            home=home,
            endpoint=endpoint,
            steward=steward or self.steward,
            steward_public=steward_public or self.steward_public,
            co_signer=co_signer,
            issued_at_ms=NOW,
        )

    def registry(self, name: str) -> MembershipRegistry:
        known = {
            being.ref: {
                body: ed25519_public(being.seeds[body]) for body in being.bodies
            }
            for being in (self.founder, self.member)
        }
        registry = MembershipRegistry(
            self.root / f"{name}-membership.sqlite",
            steward=self.steward_public,
            author_keys=lambda being: known.get(being, {}),
            signer=seed_signer(seed(f"{name}-receipts")),
            clock=lambda: NOW,
        )
        self.addCleanup(registry.close)
        return registry

    def directory(
        self, name: str, lane: Lane, *policies: dict[str, Any], tribe: str = OUR_TRIBE
    ) -> LaneDirectory:
        registry = self.registry(name)
        directory = LaneDirectory(
            lane=lane,
            tribe_ref=tribe,
            bindings=[],
            clock=lambda: NOW,
            store=self.root / f"{name}-authority.sqlite",
            signer=seed_signer(seed(f"{name}-receipts")),
            membership=registry,
        )
        self.addCleanup(directory.close)
        registry.pin(list(policies or (self.policy,)))
        return directory

    def serve(self, **published: Any) -> str:
        server = IntakeServer(("127.0.0.1", 0), {}, **published)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop() -> None:
            server.shutdown()
            server.server_close()
            thread.join(5)

        self.addCleanup(stop)
        return f"http://127.0.0.1:{server.server_address[1]}{INTAKE_PATH}"

    def envelope(
        self, being: Being, sender: str, recipient: str, *, tribe: str | None = None
    ) -> tuple[dict[str, Any], bytes]:
        payload = text_payload("hola")
        wire = seal(
            signer=being.signer(),
            sender=sender,
            recipient=recipient,
            author={"being_ref": being.ref, "embodiment_id": being.bodies[0]},
            payload=payload,
            scope="tribe",
            tribe_ref=tribe,
        )
        return wire, payload


class AdmissionTests(Fixture):
    def test_founder_pair_admission_is_adopted_by_a_receiver_that_never_saw_it(
        self,
    ) -> None:
        # The founder's host holds the admission; the newcomer's host publishes
        # its own authority and binding. The receiver knows neither record.
        founder_registry = self.registry("founder")
        founder_registry.pin([self.policy])
        newcomer_url = self.serve(
            bindings=[self.newcomer.binding("carol@host-c")],
            authorities=[self.newcomer.publication()],
        )
        admission = self.admit(self.newcomer, "carol@host-c", endpoint=newcomer_url)
        self.assertIsNotNone(founder_registry.adopt(admission))
        founder_url = self.serve(membership=founder_registry)

        receiver = self.directory("receiver", Lane(self.founder, self.member))
        receiver.add(self.member.binding("bob@host-b"))
        mailbox = Mailbox(
            self.root / "bob.sqlite",
            address="bob@host-b",
            signer=self.member.signer(),
            directory=receiver,
        )
        self.addCleanup(mailbox.close)
        wire, payload = self.envelope(self.newcomer, "carol@host-c", "bob@host-b")
        with self.assertRaises(MailboxError) as refused:
            mailbox.intake(wire, payload)
        self.assertEqual(refused.exception.code, "sender_address_unbound")
        self.assertFalse(receiver.is_member(self.newcomer.ref))

        # No operator step: reading the founder host adopts the admission, and
        # its intake hint leads to the newcomer's own publication.
        receiver.fetch(founder_url)
        self.assertTrue(receiver.is_member(self.newcomer.ref, OUR_TRIBE))
        self.assertEqual(
            receiver.membership.endpoints(), {"carol@host-c": newcomer_url}
        )
        self.assertEqual(receiver.fetch(newcomer_url), 1)
        receipt = mailbox.intake(wire, payload)
        self.assertEqual(receipt["receipt"]["state"], "entregado")

        [authority] = receiver.adoptions()
        self.assertEqual(authority["receipt"]["anchor"], "admission")
        self.assertIsNone(authority["receipt"]["previous_manifest_hash"])
        kinds = [r["receipt"]["record_schema"] for r in receiver.membership.receipts()]
        self.assertEqual(
            kinds, ["dm.tribe.admission-policy/v1", "dm.tribe.admission/v1"]
        )
        # Durable: a restarted receiver keeps both the member and its authority.
        restarted = self.directory("receiver", Lane(self.founder, self.member))
        self.assertTrue(restarted.is_member(self.newcomer.ref))
        self.assertIsNotNone(
            restarted.author_key(self.newcomer.ref, self.newcomer.bodies[0])
        )

    def test_admission_not_signed_by_the_founder_pair_is_refused(self) -> None:
        receiver = self.directory("receiver", Lane(self.founder, self.member))
        registry = receiver.membership
        stranger = seed("not-steward")
        attempts = {
            "steward alone": self.admit(self.newcomer, "carol@host-c", co_signer=None),
            "founder alone": self.admit(
                self.newcomer,
                "carol@host-c",
                steward=self.founder.signer(),
                steward_public=self.founder.public(),
            ),
            "another member co-signs": self.admit(
                self.newcomer,
                "carol@host-c",
                co_signer=(self.member.bodies[0], self.member.signer()),
            ),
            "member forges the founder body": self.admit(
                self.newcomer,
                "carol@host-c",
                co_signer=(self.founder.bodies[0], self.member.signer()),
            ),
            "unknown steward key": self.admit(
                self.newcomer,
                "carol@host-c",
                steward=seed_signer(stranger),
                steward_public=ed25519_public(stranger),
            ),
        }
        for label, record in attempts.items():
            with self.subTest(label), self.assertRaises(MembershipError) as refused:
                registry.adopt(record)
            self.assertEqual(refused.exception.code, "membership_admission_unsigned")
        tampered = self.admit(self.newcomer, "carol@host-c")
        tampered["record"]["home"] = "mallory@host-c"
        with self.assertRaises(MembershipError):
            registry.adopt(tampered)
        self.assertFalse(receiver.is_member(self.newcomer.ref))
        # And without an admission its authority is never enrolled.
        with self.assertRaises(MailboxError) as unknown:
            receiver.adopt(self.newcomer.publication())
        self.assertEqual(unknown.exception.code, "authority_being_unknown")

    def test_policy_for_a_pinned_tribe_cannot_be_replaced(self) -> None:
        receiver = self.directory("receiver", Lane(self.founder, self.member))
        weaker = sign_policy(
            tribe_ref=OUR_TRIBE,
            steward=self.steward,
            steward_public=self.steward_public,
            issued_at_ms=NOW + 1,
        )
        with self.assertRaises(MembershipError) as refused:
            receiver.membership.adopt(weaker)
        self.assertEqual(refused.exception.code, "membership_policy_conflict")
        unsigned = sign_policy(
            tribe_ref="dm:tribe:v1:third",
            steward=self.steward,
            steward_public=self.steward_public,
            co_signer_being_ref=self.founder.ref,
            issued_at_ms=NOW,
        )
        with self.assertRaises(MembershipError) as refused:
            receiver.membership.adopt(unsigned)
        self.assertEqual(refused.exception.code, "membership_admission_unsigned")


class CoSignerTrustTests(Fixture):
    """§2.1: a new being trusts its tribe's co-signer before pinning the policy."""

    def fresh(self, name: str) -> tuple[LaneDirectory, MembershipRegistry]:
        # The new being's host knows only itself: never the founder.
        registry = MembershipRegistry(
            self.root / f"{name}-membership.sqlite",
            steward=self.steward_public,
            signer=seed_signer(seed(f"{name}-receipts")),
            clock=lambda: NOW,
        )
        self.addCleanup(registry.close)
        directory = LaneDirectory(
            lane=Lane(self.newcomer),
            tribe_ref=OUR_TRIBE,
            bindings=[],
            clock=lambda: NOW,
            store=self.root / f"{name}-authority.sqlite",
            signer=seed_signer(seed(f"{name}-receipts")),
            membership=registry,
        )
        self.addCleanup(directory.close)
        return directory, registry

    def test_without_prior_trust_the_policy_cannot_be_pinned(self) -> None:
        _, registry = self.fresh("newcomer")
        with self.assertRaises(MembershipError) as refused:
            registry.pin([self.policy])
        self.assertEqual(refused.exception.code, "membership_admission_unsigned")

    def test_named_co_signer_authority_is_anchored_by_the_policy(self) -> None:
        directory, registry = self.fresh("newcomer")
        named = registry.named_co_signers([self.policy])
        self.assertEqual(named, {self.founder.ref})
        [receipt] = directory.anchor_co_signers([self.founder.publication()], named)
        self.assertEqual(receipt["receipt"]["anchor"], "policy")
        self.assertEqual(receipt["receipt"]["being_ref"], self.founder.ref)
        self.assertIsNone(receipt["receipt"]["previous_manifest_hash"])
        registry.pin([self.policy])
        self.assertEqual(
            registry.policy(OUR_TRIBE)["co_signer_being_ref"], self.founder.ref
        )
        # Admissions the founder pair signed are now adopted from a peer.
        self.assertIsNotNone(registry.adopt(self.admit(self.newcomer, "carol@host-c")))
        self.assertTrue(directory.is_member(self.newcomer.ref, OUR_TRIBE))
        # A restarted host re-verifies the stored authority: no new receipt.
        directory.close()
        registry.close()
        again, again_registry = self.fresh("newcomer")
        self.assertEqual(
            again.anchor_co_signers([self.founder.publication()], named), []
        )
        again_registry.pin([self.policy])
        self.assertEqual(len(again.adoptions()), 1)
        self.assertIsNotNone(again.author_key(self.founder.ref, self.founder.bodies[0]))

    def test_only_a_steward_named_co_signer_is_anchored(self) -> None:
        directory, registry = self.fresh("newcomer")
        named = registry.named_co_signers([self.policy])
        # Another being's authority is not anchored by a policy naming the founder.
        with self.assertRaises(MailboxError) as refused:
            directory.anchor_co_signers([self.member.publication()], named)
        self.assertEqual(refused.exception.code, "co_signer_not_named")
        self.assertEqual(directory.adoptions(), [])
        # A policy the steward did not sign names nobody.
        stranger = seed("not-steward")
        forged = sign_policy(
            tribe_ref=OUR_TRIBE,
            steward=seed_signer(stranger),
            steward_public=ed25519_public(stranger),
            co_signer_being_ref=self.member.ref,
            co_signer=(self.member.bodies[0], self.member.signer()),
            issued_at_ms=NOW,
        )
        with self.assertRaises(MembershipError):
            registry.named_co_signers([forged])
        # A tampered authority does not verify.
        tampered = self.founder.publication()
        credential = tampered["document"]["credentials"][0]
        credential["body"]["signing_key"]["public"] = b64url(self.member.public())
        with self.assertRaises(MailboxError) as broken:
            directory.anchor_co_signers([tampered], named)
        self.assertEqual(broken.exception.code, "authority_unverified")

    def test_authority_the_runtime_already_trusts_is_not_replaced(self) -> None:
        registry = MembershipRegistry(
            None, steward=self.steward_public, clock=lambda: NOW
        )
        directory = LaneDirectory(
            lane=Lane(self.founder, self.newcomer),
            tribe_ref=OUR_TRIBE,
            bindings=[],
            clock=lambda: NOW,
            store=self.root / "trusted-authority.sqlite",
            membership=registry,
        )
        self.addCleanup(directory.close)
        named = registry.named_co_signers([self.policy])
        self.assertEqual(
            directory.anchor_co_signers([self.founder.publication()], named), []
        )
        self.assertEqual(directory.adoptions(), [])
        registry.pin([self.policy])


def co_sign_again(record: dict[str, Any], being: Being, index: int) -> dict[str, Any]:
    """The same text and steward signature, co-signed by another body."""
    return co_sign(
        with_steward(record["record"], record["signatures"]["steward"]),
        being.bodies[index],
        being.signer(index),
    )


class RetiredSignerTests(Fixture):
    """§2.2: what a retired body co-signed, before and after its retirement."""

    fresh = CoSignerTrustTests.fresh

    def setUp(self) -> None:
        super().setUp()
        # A second steward key, added jointly by itself and the founder.
        second = seed("steward-second")
        self.second, self.second_public = seed_signer(second), ed25519_public(second)
        alpha = (self.founder.bodies[0], self.founder.signer())
        body = credential_body(
            tribe_ref=OUR_TRIBE,
            steward_kid=steward_kid(self.steward_public),
            action="add",
            credential=b64url(self.second_public),
            issued_at_ms=NOW,
        )
        own = {
            "kid": steward_kid(self.second_public),
            "signature": b64url(self.second(domain_bytes(body["schema"], body))),
        }
        self.key = co_sign(with_steward(body, own), *alpha)
        self.records = [
            self.policy,
            self.key,
            self.admit(self.member, "bob@host-b"),
            # Signed with the added key: it depends on that record too.
            self.admit(
                self.newcomer,
                "carol@host-c",
                steward=self.second,
                steward_public=self.second_public,
            ),
        ]
        self.ids = [MembershipRegistry._record_id(r["record"]) for r in self.records]

    def host(self, name: str) -> tuple[LaneDirectory, MembershipRegistry]:
        directory, registry = self.fresh(name)
        directory.anchor_co_signers(
            [self.founder.publication()], registry.named_co_signers([self.policy])
        )
        return directory, registry

    def by_steward(self, body: dict[str, Any]) -> dict[str, Any]:
        signature = b64url(self.steward(domain_bytes(body["schema"], body)))
        kid = steward_kid(self.steward_public)
        return with_steward(body, {"kid": kid, "signature": signature})

    def key_change(self, action: str, public: bytes) -> dict[str, Any]:
        return credential_body(
            tribe_ref=OUR_TRIBE,
            steward_kid=steward_kid(self.steward_public),
            action=action,
            credential=b64url(public),
            issued_at_ms=NOW,
        )

    def homes(self, registry: MembershipRegistry) -> dict[str, str]:
        return registry.homes(OUR_TRIBE)

    def test_new_host_needs_the_three_records_signed_by_an_active_body(self) -> None:
        self.founder.retire(self.founder.bodies[0])
        directory, registry = self.host("late")
        keys = directory._active_keys(self.founder.ref)
        self.assertEqual(set(keys), {self.founder.bodies[1]})
        self.assertEqual(
            registry.arrival([], self.records)[0],
            {record_id: ["co_signer"] for record_id in self.ids},
        )
        self.assertEqual(registry.records(), [])  # naming adopts nothing
        self.assertEqual(len(registry.adopt_all(self.records)[1]), 4)
        again = [co_sign_again(r, self.founder, 1) for r in self.records]
        # Only what is still missing is named, whatever depends on it.
        self.assertEqual(
            registry.arrival([again[0]], [self.key, *again[2:]])[0],
            {self.ids[1]: ["co_signer"]},
        )
        self.assertEqual(registry.arrival([], again)[0], {})
        self.assertEqual(registry.adopt_all(again)[1], [])
        self.assertEqual(len(self.homes(registry)), 2)

    def test_another_defect_is_not_reported_as_a_retired_co_signer(self) -> None:
        self.founder.retire(self.founder.bodies[0])
        _, registry = self.host("late")
        forged = copy.deepcopy(self.records[2])
        forged["signatures"]["steward"]["signature"] = b64url(bytes(64))
        wrong = co_sign(
            with_steward(self.policy["record"], self.policy["signatures"]["steward"]),
            self.founder.bodies[1],
            self.founder.signer(0),
        )
        self.assertEqual(registry.arrival([wrong], [])[0], {})
        self.assertEqual(
            list(registry.arrival([self.policy], [forged])[0]), [self.ids[0]]
        )

    def test_what_another_co_signature_would_not_fix_is_not_named(self) -> None:
        first, second = self.records[2], self.admit(self.member, "bob@host-b")
        removal = sign_removal(
            tribe_ref=OUR_TRIBE,
            admission_id=first["record"]["admission_id"],
            being_ref=self.member.ref,
            signer=self.steward,
            signer_public=self.steward_public,
            issued_at_ms=NOW,
        )
        self.founder.retire(self.founder.bodies[0])
        _, registry = self.host("late")
        policy, key, first = (
            co_sign_again(r, self.founder, 1) for r in (self.policy, self.key, first)
        )
        # Two admissions of one member: refused with any co-signature, until
        # the removal between them is carried too.
        self.assertEqual(registry.arrival([policy], [first, second])[0], {})
        again = co_sign_again(second, self.founder, 1)
        [name] = registry.arrival([policy], [first, removal, second])[0]
        self.assertEqual(name, "admission:" + second["record"]["admission_id"])
        # An admission whose steward key addition is missing, likewise.
        late = self.records[3]
        self.assertEqual(registry.arrival([policy], [late])[0], {})
        self.assertEqual(
            list(registry.arrival([policy], [key, late])[0]), [self.ids[3]]
        )
        # The key was added already: a second addition stays refused.
        registry.pin([policy])
        self.assertIsNotNone(registry.adopt(key))
        self.assertEqual(registry.arrival([], [self.key])[0], {})
        self.assertEqual(registry.adopt_all([first, removal, again])[1], [])
        self.assertEqual(self.homes(registry), {self.member.ref: "bob@host-b"})

    def test_a_removed_member_does_not_return_on_the_new_host(self) -> None:
        """§7: all the records are carried, or the application is refused."""
        beta = (self.founder.bodies[1], self.founder.signer(1))
        # Co-signed by the body that stays active, removed with the second key.
        admission = self.admit(self.member, "bob@host-b", co_signer=beta)
        removal = sign_removal(
            tribe_ref=OUR_TRIBE,
            admission_id=admission["record"]["admission_id"],
            being_ref=self.member.ref,
            signer=self.second,
            signer_public=self.second_public,
            issued_at_ms=NOW,
        )
        retired = self.by_steward(self.key_change("retire", self.second_public))
        current, held = self.host("current")
        self.assertEqual(
            held.adopt_all([self.policy, self.key, admission, removal])[1], []
        )
        self.founder.retire(self.founder.bodies[0])
        url = self.serve(membership=held)

        def carried() -> list[dict[str, Any]]:
            # Everything the current host publishes, co-signed again if needed.
            return [
                co_sign_again(record, self.founder, 1)
                if record["signatures"].get("co_signer", {}).get("embodiment_id")
                == self.founder.bodies[0]
                else record
                for record in current._read(url, 10.0)["membership"]
            ]

        late, registry = self.host("late")
        self.assertEqual(registry.adopt_all(carried())[1], [])
        for _ in range(2):
            late.fetch(url)
        self.assertEqual((self.homes(registry), self.homes(held)), ({}, {}))
        late.close()
        registry.close()
        late, registry = self.host("late")
        late.fetch(url)
        self.assertEqual(self.homes(registry), {})
        # With the key that signed the removal retired, a new host cannot
        # verify it: that is a refusal, not a roster with the member back.
        self.assertIsNotNone(held.adopt(retired))
        self.assertEqual(self.homes(held), {})
        _, later = self.host("later")
        self.assertEqual(
            later.adopt_all(carried())[1], ["membership_removal_not_steward"]
        )

    def test_hosts_with_either_signature_converge_on_the_one_that_holds(self) -> None:
        current, current_registry = self.host("current")
        self.assertEqual(current_registry.adopt_all(self.records)[1], [])
        self.founder.retire(self.founder.bodies[0])
        # The current host learns the retirement and keeps what it adopted.
        current.adopt(self.founder.publication(), source="peer")
        self.assertEqual(
            set(current._active_keys(self.founder.ref)), {self.founder.bodies[1]}
        )
        self.assertEqual(current_registry.arrival([], self.records)[0], {})
        late, late_registry = self.host("late")
        again = [co_sign_again(r, self.founder, 1) for r in self.records]
        self.assertEqual(late_registry.adopt_all(again)[1], [])
        homes = self.homes(late_registry)
        self.assertEqual((len(homes), self.homes(current_registry)), (2, homes))
        old_url, new_url = (
            self.serve(membership=r) for r in (current_registry, late_registry)
        )
        # The old copies reach the new host: nothing changes, nothing is refused.
        before = (late_registry.records(), late_registry.receipts())
        received = late._read(old_url, 10.0)["membership"]
        self.assertEqual(received, current_registry.records())
        self.assertNotEqual(received, before[0])
        self.assertEqual(late_registry.adopt_all(received), ([], []))
        late.fetch(old_url)
        self.assertEqual((late_registry.records(), late_registry.receipts()), before)
        # The new copies reach the current host: it keeps those from now on.
        held = {MembershipRegistry._record_id(r["record"]): r for r in received}
        count = len(current_registry.receipts())
        current.fetch(new_url)
        self.assertEqual(current_registry.records(), late_registry.records())
        receipts = [r["receipt"] for r in current_registry.receipts()[count:]]
        self.assertEqual(
            {r["record_id"]: r["replaces"]["signatures"] for r in receipts},
            {record_id: r["signatures"] for record_id, r in held.items()},
        )
        current.fetch(new_url)
        self.assertEqual(len(current_registry.receipts()), count + len(self.ids))
        self.assertEqual(self.homes(current_registry), homes)
        current.close()
        current_registry.close()
        _, restarted = self.host("current")
        self.assertEqual(self.homes(restarted), homes)
        self.assertEqual(restarted.records(), late_registry.records())

    def test_a_proof_that_holds_or_another_text_is_never_replaced(self) -> None:
        directory, registry = self.host("current")
        self.assertEqual(registry.adopt_all(self.records)[1], [])
        before = (registry.records(), registry.receipts())
        again = [co_sign_again(r, self.founder, 1) for r in self.records]
        self.assertEqual(registry.adopt_all(again), ([], []))
        self.assertEqual((registry.records(), registry.receipts()), before)
        # Another text under the same id, correctly signed, stays refused, also
        # when the proof held is not valid any more.
        body = {**self.records[2]["record"], "home": "bob@elsewhere"}
        other = co_sign(
            self.by_steward(body), self.founder.bodies[1], self.founder.signer(1)
        )
        for retired in (False, True):
            if retired:
                self.founder.retire(self.founder.bodies[0])
                directory.adopt(self.founder.publication(), source="peer")
            with self.assertRaises(MembershipError) as refused:
                registry.adopt(other)
            self.assertEqual(refused.exception.code, "membership_record_conflict")
        self.assertEqual((registry.records(), registry.receipts()), before)
        # A copy that does not hold either changes nothing.
        broken = copy.deepcopy(again[2])
        broken["signatures"]["co_signer"]["signature"] = b64url(bytes(64))
        self.assertIsNone(registry.adopt(broken))
        self.assertEqual((registry.records(), registry.receipts()), before)

    def test_a_removal_signed_again_reaches_a_host_that_was_off(self) -> None:
        third = seed("steward-third")
        third_sign, third_public = seed_signer(third), ed25519_public(third)
        admission = self.records[2]
        base = [self.policy, self.key, admission]
        removal = sign_removal(
            tribe_ref=OUR_TRIBE,
            admission_id=admission["record"]["admission_id"],
            being_ref=self.member.ref,
            signer=self.second,
            signer_public=self.second_public,
            issued_at_ms=NOW,
        )
        hosts = {name: self.host(name) for name in ("current", "stale", "off")}
        for _, registry in hosts.values():
            self.assertEqual(registry.adopt_all(base)[1], [])
        # A third key is added after the removal; then the second one retires.
        changes = [
            self.by_steward(self.key_change("add", third_public)),
            self.by_steward(self.key_change("retire", self.second_public)),
        ]
        for name in ("current", "stale"):
            registry = hosts[name][1]
            for record in (removal, *changes):
                self.assertIsNotNone(registry.adopt(record))
            self.assertEqual(self.homes(registry), {})
        off, registry = hosts["off"]
        off.fetch(self.serve(membership=hosts["stale"][1]))
        self.assertEqual(len(self.homes(registry)), 1)  # the removal is refused
        # The same removal, signed with the third key, is given to one host.
        body = removal["record"]
        signature = b64url(third_sign(domain_bytes(body["schema"], body)))
        again = with_steward(
            body, {"kid": steward_kid(third_public), "signature": signature}
        )
        held = hosts["current"][1]
        self.assertIsNotNone(held.adopt(again))
        off.fetch(self.serve(membership=held))
        for name in ("current", "off"):
            hosts[name][0].close()
            hosts[name][1].close()
            hosts[name] = self.host(name)
        for name in ("current", "off"):
            directory, registry = hosts[name]
            # Back to a peer that still publishes the old copy.
            directory.fetch(self.serve(membership=hosts["stale"][1]))
            self.assertEqual(self.homes(registry), {})
            self.assertIn(again, registry.records())
            self.assertEqual(
                {key.kid for key in registry.steward_keys()},
                {steward_kid(self.steward_public), steward_kid(third_public)},
            )

    def spread(self, *, knew_key: bool, new_body: bool) -> None:
        """A removal reaches a host that was off, once `arrival` finds nothing.

        The policy and the admission are co-signed by the body that stays; the
        second key's addition, by the one that retires. The second key then
        retires the pinned one and signs its removal again.
        """
        policy = co_sign_again(self.policy, self.founder, 1)
        admission = co_sign_again(self.records[2], self.founder, 1)
        removal = sign_removal(
            tribe_ref=OUR_TRIBE,
            admission_id=admission["record"]["admission_id"],
            being_ref=self.member.ref,
            signer=self.steward,
            signer_public=self.steward_public,
            issued_at_ms=NOW,
        )

        def by_second(body: dict[str, Any]) -> dict[str, Any]:
            signature = b64url(self.second(domain_bytes(body["schema"], body)))
            kid = steward_kid(self.second_public)
            return with_steward(body, {"kid": kid, "signature": signature})

        hosts = {name: self.host(name) for name in ("source", "stale", "off")}
        for name, (_, registry) in hosts.items():
            keys = [self.key] if knew_key or name != "off" else []
            self.assertEqual(registry.adopt_all([policy, *keys, admission])[1], [])
        for name in ("source", "stale"):
            self.assertIsNotNone(hosts[name][1].adopt(removal))
        self.founder.retire(self.founder.bodies[0])
        signer = 1
        if new_body:  # one that the host that was off never met
            self.founder.enroll("omega")
            signer = self.founder.bodies.index("embodiment:founder-omega")
        for name in ("source", "stale"):
            hosts[name][0].adopt(self.founder.publication(), source="peer")
        retire = by_second(self.key_change("retire", self.steward_public))
        again = by_second(removal["record"])
        source = hosts["source"][1]
        receipts, refusals = source.adopt_all([retire, again], source="attach")
        self.assertEqual((len(receipts), refusals), (2, []))
        self.assertIsNotNone(hosts["stale"][1].adopt(retire))

        def undelivered() -> dict[str, list[str]]:
            empty = MembershipRegistry(
                None, steward=self.steward_public, author_keys=source.author_keys
            )
            pending, refused = empty.arrival([], source.records())
            self.assertEqual(refused, {})
            return pending

        entered = MembershipRegistry._record_id(admission["record"])
        self.assertEqual(
            undelivered(), {self.ids[1]: ["co_signer"], entered: ["steward"]}
        )
        body = by_second(admission["record"])
        self.assertIsNotNone(source.adopt(co_sign_again(body, self.founder, signer)))
        self.assertIsNotNone(
            source.adopt(co_sign_again(self.key, self.founder, signer))
        )
        self.assertEqual(undelivered(), {})
        url = self.serve(membership=source, authorities=[self.founder.publication()])
        off, registry = hosts["off"]
        off.fetch(url)
        self.assertEqual(self.homes(registry), {})
        self.assertEqual(registry.records(), source.records())
        off.close()
        registry.close()
        off, registry = self.host("off")
        off.fetch(self.serve(membership=hosts["stale"][1]))
        self.assertEqual(self.homes(registry), {})
        self.assertEqual(registry.records(), source.records())
        self.assertEqual(
            [key.kid for key in registry.steward_keys()],
            [steward_kid(self.second_public)],
        )

    def test_a_removal_reaches_a_host_that_knew_the_key_that_signs_it(self) -> None:
        self.spread(knew_key=True, new_body=False)

    def test_a_removal_reaches_a_host_that_never_met_that_key(self) -> None:
        self.spread(knew_key=False, new_body=False)

    def test_a_removal_reaches_a_host_that_never_met_the_co_signing_body(self) -> None:
        self.spread(knew_key=False, new_body=True)

    def test_the_authority_of_a_known_being_is_read_before_the_records(self) -> None:
        def by_second(body: dict[str, Any]) -> dict[str, Any]:
            signature = b64url(self.second(domain_bytes(body["schema"], body)))
            kid = steward_kid(self.second_public)
            return with_steward(body, {"kid": kid, "signature": signature})

        admission = self.admit(
            self.member,
            "bob@host-b",
            steward=self.second,
            steward_public=self.second_public,
        )
        off, registry = self.host("off")
        source, published = self.host("source")
        for each in (registry, published):
            self.assertEqual(each.adopt_all([self.policy, self.key, admission])[1], [])
        self.founder.enroll("omega")
        omega = "embodiment:founder-omega"
        index = self.founder.bodies.index(omega)
        source.adopt(self.founder.publication(), source="peer")
        # Another tribe's policy, co-signed by the new body; the pinned key then
        # retires, and a third key added under that policy signs the removal.
        third = seed("steward-third")
        third_public = ed25519_public(third)
        other = sign_policy(
            tribe_ref=OTHER_TRIBE,
            steward=self.steward,
            steward_public=self.steward_public,
            co_signer_being_ref=self.founder.ref,
            co_signer=(omega, self.founder.signer(index)),
            issued_at_ms=NOW,
        )
        added = {**self.key_change("add", third_public), "tribe_ref": OTHER_TRIBE}
        removal = sign_removal(
            tribe_ref=OUR_TRIBE,
            admission_id=admission["record"]["admission_id"],
            being_ref=self.member.ref,
            signer=seed_signer(third),
            signer_public=third_public,
            issued_at_ms=NOW,
        )
        for record in (
            other,
            by_second(self.key_change("retire", self.steward_public)),
            by_second(added),
            removal,
        ):
            self.assertIsNotNone(published.adopt(record))
        off.fetch(
            self.serve(membership=published, authorities=[self.founder.publication()])
        )
        self.assertEqual(registry.records(), published.records())
        self.assertEqual(self.homes(registry), {})
        off.close()
        registry.close()
        self.assertEqual(self.homes(self.host("off")[1]), {})

    def test_a_reading_that_fails_is_never_an_empty_publication(self) -> None:
        unreadable = [b"[]", b"{", b"[" * 100_000] + [
            b'{"bindings":[],"%s":%s}' % (name, value)
            for name in (b"membership", b"authorities", b"bindings")
            for value in (b"null", b"{}", b'""', b"0")
        ]
        answers = [
            ("publication_cut_short", 200, b'{"bindings":[]}', 400),
            ("publication_refused", 404, b"{}", 2),
            *(("publication_unreadable", 200, raw, len(raw)) for raw in unreadable),
        ]
        directory, _ = self.host("off")
        for code, status, raw, announced in answers:

            class Handler(http.server.BaseHTTPRequestHandler):
                answer = (status, raw, announced)

                def log_message(self, *_: Any) -> None:
                    return

                def do_GET(self) -> None:
                    self.send_response(self.answer[0])
                    self.send_header("Content-Length", str(self.answer[2]))
                    self.end_headers()
                    self.wfile.write(self.answer[1])

            server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            url = f"http://127.0.0.1:{server.server_address[1]}{INTAKE_PATH}"
            with self.subTest(code=code, raw=raw[:60]):
                self.assertEqual(directory.fetch(url), 0)
                self.assertEqual(directory.unread[url], code)
            server.shutdown()
            server.server_close()
            thread.join(5)
            directory.fetch(url)
            self.assertEqual(directory.unread[url], "publication_no_answer")

    def test_a_key_added_by_a_retired_pinned_key_is_pending(self) -> None:
        # A host may have met the retirement and missed another key's addition.
        third = ed25519_public(seed("steward-third"))
        _, source = self.host("source")
        _, partial = self.host("partial")
        added = self.by_steward(self.key_change("add", third))
        body = self.key_change("retire", self.steward_public)
        signature = b64url(self.second(domain_bytes(body["schema"], body)))
        kid = steward_kid(self.second_public)
        retire = with_steward(body, {"kid": kid, "signature": signature})
        for registry, changes in ((source, [added]), (partial, [])):
            self.assertEqual(
                registry.adopt_all([self.policy, self.key, *changes])[1], []
            )
            self.assertIsNotNone(registry.adopt(retire))
        self.assertEqual(
            partial.adopt_all(source.records())[1], ["membership_steward_unsigned"]
        )
        _, empty = self.host("empty")
        name = "credential:add:" + steward_kid(third)
        self.assertEqual(empty.arrival([], source.records()), ({name: ["steward"]}, {}))
        body = added["record"]
        signature = b64url(self.second(domain_bytes(body["schema"], body)))
        again = with_steward(body, {"kid": kid, "signature": signature})
        self.assertIsNotNone(source.adopt(again))
        self.assertEqual(empty.arrival([], source.records()), ({}, {}))
        self.assertEqual(partial.adopt_all(source.records())[1], [])

    def test_a_key_does_not_vouch_for_its_own_addition(self) -> None:
        directory, registry = self.host("current")
        self.assertEqual(registry.adopt_all([self.policy, self.key])[1], [])
        self.founder.retire(self.founder.bodies[0])
        directory.adopt(self.founder.publication(), source="peer")
        alone = with_steward(self.key["record"], self.key["signatures"]["steward"])
        self.assertIsNone(registry.adopt(alone))
        self.assertIn(self.key, registry.records())
        by_first = self.by_steward(self.key["record"])
        self.assertIsNotNone(registry.adopt(by_first))
        # The policy is read before any key change: only the pinned key signs it.
        self.assertIsNotNone(
            registry.adopt(co_sign_again(self.policy, self.founder, 1))
        )
        _, late = self.host("late")
        self.assertEqual(late.adopt_all(registry.records())[1], [])

    def test_a_record_carried_with_both_proofs_is_not_named(self) -> None:
        self.founder.retire(self.founder.bodies[0])
        _, registry = self.host("late")
        both = [
            r
            for old in self.records
            for r in (old, co_sign_again(old, self.founder, 1))
        ]
        self.assertEqual(registry.arrival([], both)[0], {})
        self.assertEqual(registry.arrival([], both[::-1])[0], {})
        self.assertEqual(registry.adopt_all(both)[1], [])

    def test_a_retired_key_whose_addition_is_signed_again_stays_retired(self) -> None:
        _, registry = self.host("current")
        self.assertEqual(registry.adopt_all([self.policy, self.key])[1], [])
        retire = self.by_steward(self.key_change("retire", self.second_public))
        self.assertIsNotNone(registry.adopt(retire))
        self.founder.retire(self.founder.bodies[0])
        directory, fresh = self.host("current-after")
        registry.author_keys = directory._active_keys
        self.assertEqual(fresh.records(), [])
        again = [co_sign_again(r, self.founder, 1) for r in (self.policy, self.key)]
        self.assertEqual(len(registry.adopt_all(again)[0]), 2)
        kids = [steward_kid(self.steward_public)]
        self.assertEqual([key.kid for key in registry.steward_keys()], kids)
        registry.close()
        _, restarted = self.host("current")
        self.assertEqual([key.kid for key in restarted.steward_keys()], kids)


class RemovalTests(Fixture):
    def test_only_a_steward_signed_removal_ends_membership_on_every_receiver(
        self,
    ) -> None:
        admission = self.admit(self.member, "bob@host-b")
        receivers = [
            self.directory(name, Lane(self.founder, self.member))
            for name in ("alpha", "beta")
        ]
        source = self.registry("source")
        source.pin([self.policy])
        source.adopt(admission)
        admission_id = admission["record"]["admission_id"]

        def removal(signer: Any, public: bytes, **extra: Any) -> dict[str, Any]:
            return sign_removal(
                tribe_ref=OUR_TRIBE,
                admission_id=admission_id,
                being_ref=self.member.ref,
                signer=signer,
                signer_public=public,
                issued_at_ms=NOW + 5,
                **extra,
            )

        refused_removals = {
            "Founder alone": removal(self.founder.signer(), self.founder.public()),
            "another member": removal(self.member.signer(), self.member.public()),
            "steward with a co-signature": removal(
                self.steward,
                self.steward_public,
                co_signer=(self.founder.bodies[0], self.founder.signer()),
            ),
        }
        for label, record in refused_removals.items():
            with self.subTest(label), self.assertRaises(MembershipError) as refused:
                source.adopt(record)
            self.assertEqual(refused.exception.code, "membership_removal_not_steward")

        url = self.serve(membership=source)
        for receiver in receivers:
            receiver.fetch(url)
            self.assertTrue(receiver.is_member(self.member.ref))
        self.assertIsNotNone(source.adopt(removal(self.steward, self.steward_public)))
        for receiver in receivers:
            receiver.fetch(url)
            self.assertFalse(receiver.is_member(self.member.ref))
            receiver.add(self.member.binding("bob@host-b"))
            mailbox = Mailbox(
                self.root / f"{id(receiver)}.sqlite",
                address="founder@host-a",
                signer=self.founder.signer(),
                directory=receiver,
            )
            self.addCleanup(mailbox.close)
            wire, payload = self.envelope(self.member, "bob@host-b", "founder@host-a")
            with self.assertRaises(MailboxError) as intake:
                mailbox.intake(wire, payload)
            self.assertEqual(intake.exception.code, "sender_not_member")
            schemas = [
                r["receipt"]["record_schema"] for r in receiver.membership.receipts()
            ]
            self.assertEqual(schemas[-1], "dm.tribe.removal/v1")

    def test_removal_before_its_admission_is_retried_not_guessed(self) -> None:
        registry = self.registry("early")
        registry.pin([self.policy])
        admission = self.admit(self.member, "bob@host-b")
        removal = sign_removal(
            tribe_ref=OUR_TRIBE,
            admission_id=admission["record"]["admission_id"],
            being_ref=self.member.ref,
            signer=self.steward,
            signer_public=self.steward_public,
            issued_at_ms=NOW + 5,
        )
        with self.assertRaises(MembershipError) as refused:
            registry.adopt(removal)
        self.assertEqual(refused.exception.code, "membership_admission_unknown")
        receipts, refusals = registry.adopt_all([removal, admission])
        self.assertEqual(len(receipts), 2)
        self.assertEqual(refusals, [])
        self.assertFalse(registry.is_member(self.member.ref, OUR_TRIBE))


class World(Fixture):
    """Hosts sharing one trusted view; transport is in memory."""

    def build(
        self, admissions: list[dict[str, Any]], policies: list[dict[str, Any]]
    ) -> None:
        lane = Lane(self.founder, self.member, self.newcomer)
        self.world = self.directory("world", lane, *policies)
        for record in admissions:
            self.world.membership.adopt(record)
        self.mailboxes: dict[str, Mailbox] = {}
        self.channels: dict[str, MailboxChannel] = {}
        hosts = {
            "founder@host-a": (self.founder, 0),
            "founder@host-b": (self.founder, 1),
            "bob@host-b": (self.member, 0),
            "carol@host-c": (self.newcomer, 0),
        }
        for address, (being, index) in hosts.items():
            self.world.add(being.binding(address, index))
        registry = self.world.membership

        def recipients_for(tribe: str) -> Any:
            def recipients(destination: Any) -> list[str]:
                homes = registry.homes(tribe)
                if destination is not None:
                    home = homes.get(destination.get("being_ref", ""))
                    return [] if home is None else [home]
                return list(homes.values())

            return recipients

        for address, (being, index) in hosts.items():
            mailbox = Mailbox(
                self.root / f"{address}.sqlite",
                address=address,
                signer=being.signer(index),
                directory=self.world,
            )
            outbox = Outbox(
                self.root / f"{address}-outbox.sqlite",
                sender=address,
                directory=self.world,
                transport=lambda to, wire, payload: self.mailboxes[to].intake(
                    wire, payload
                ),
            )
            self.addCleanup(mailbox.close)
            self.addCleanup(outbox.close)
            self.mailboxes[address] = mailbox
            self.channels[address] = MailboxChannel(
                mailbox=mailbox,
                outbox=outbox,
                author={"being_ref": being.ref, "embodiment_id": being.bodies[index]},
                signer=being.signer(index),
                recipients=recipients_for(OUR_TRIBE),
                policy={"address": address},
                we=tuple(
                    other
                    for other, (peer, _) in hosts.items()
                    if peer is being and other != address
                ),
                tribe_ref=OUR_TRIBE,
                recipients_for=recipients_for,
                membership=registry,
            )

    def send(self, channel: MailboxChannel, text: str) -> dict[str, Any]:
        return channel.send(
            client_id="c",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text=text,
        )


class DeliveryToBeingTests(World):
    def test_tribe_message_reaches_the_being_once_and_the_integrator_routes_it(
        self,
    ) -> None:
        self.build(
            [
                self.admit(self.founder, "founder@host-a"),
                self.admit(self.member, "bob@host-b"),
            ],
            [self.policy],
        )
        sent = self.send(self.channels["bob@host-b"], "noticia para la tribu")
        # Founder has two active bodies but one home: one envelope, one receipt.
        self.assertEqual(
            [(leg["recipient"], leg["state"]) for leg in sent["recipients"]],
            [("founder@host-a", "entregado")],
        )
        self.assertEqual(self.channels["founder@host-b"].page(after=0, limit=10), [])

        integrator = self.channels["founder@host-a"]
        [row] = integrator.page(after=0, limit=10)
        message_id = row["message"]["event_id"]
        routed = integrator.route_within_being(message_id, to="founder@host-b")
        self.assertEqual((routed["kind"], routed["state"]), ("forward", "entregado"))
        [forwarded] = self.channels["founder@host-b"].page(after=0, limit=10)
        message = forwarded["message"]
        self.assertEqual(message["scope"], "we")
        self.assertEqual(message["payload"]["body"]["text"], "noticia para la tribu")
        self.assertEqual(message["routed"]["original_message_id"], message_id)
        self.assertEqual(
            message["routed"]["original_author"]["being_ref"], self.member.ref
        )
        self.assertEqual(message["routed"]["routed_by"]["being_ref"], self.founder.ref)
        # Repeating the route is idempotent: same id, no second copy.
        integrator.route_within_being(message_id, to="founder@host-b")
        self.assertEqual(len(self.mailboxes["founder@host-b"].messages()), 1)

        # Another harness of the same being on this host: a local handoff.
        local = integrator.route_within_being(message_id, to=self.founder.bodies[1])
        self.assertEqual(local["kind"], "local_handoff")
        self.assertEqual(
            [r["kind"] for r in self.mailboxes["founder@host-a"].routes_of(message_id)],
            ["forward", "local_handoff"],
        )
        with self.assertRaises(MailboxError) as refused:
            integrator.route_within_being(message_id, to=self.member.bodies[0])
        self.assertEqual(refused.exception.code, "route_target_unknown")

    def test_siblings_come_from_signed_bindings_not_host_configuration(
        self,
    ) -> None:
        self.build(
            [
                self.admit(self.founder, "founder@host-a"),
                self.admit(self.member, "bob@host-b"),
            ],
            [self.policy],
        )
        integrator = self.channels["founder@host-a"]
        # An address only named in host configuration is not a sibling.
        integrator.we = ("founder@host-z",)
        self.assertEqual(integrator.siblings(), ("founder@host-b",))
        self.send(self.channels["bob@host-b"], "para el ser")
        [row] = integrator.page(after=0, limit=10)
        with self.assertRaises(MailboxError) as refused:
            integrator.route_within_being(
                row["message"]["event_id"], to="founder@host-z"
            )
        self.assertEqual(refused.exception.code, "route_target_unknown")
        # Another being's signed address is never a sibling either.
        self.assertNotIn("bob@host-b", integrator.siblings())

    def test_peer_reading_one_host_verifies_mail_from_the_beings_other_host(
        self,
    ) -> None:
        """A being's hosts republish each other's signed addresses."""
        lane = Lane(self.founder, self.member, self.newcomer)
        home = self.directory("home", lane)
        home.membership.adopt(self.admit(self.founder, "founder@host-a"))
        home.membership.adopt(self.admit(self.member, "bob@host-b"))
        old = self.founder.binding("founder@host-a", 1)
        for binding in (
            self.founder.binding("founder@host-a", 0),
            self.founder.binding("founder@host-b", 1),
            self.member.binding("bob@host-b", 0),
        ):
            self.assertTrue(home.add(binding))
        home.served = "founder@host-a"
        # The sibling's own host confirms its address; only then is it relayed.
        sibling = self.serve(bindings=[self.founder.binding("founder@host-b", 1)])
        home.route = {"founder@host-b": sibling}.get
        self.assertEqual(home.fetch(sibling), 1)
        mailbox = Mailbox(
            self.root / "home.sqlite",
            address="founder@host-a",
            signer=self.founder.signer(0),
            directory=home,
        )
        outbox = Outbox(
            self.root / "home-outbox.sqlite",
            sender="founder@host-a",
            directory=home,
            transport=lambda *_: {},
        )
        self.addCleanup(mailbox.close)
        self.addCleanup(outbox.close)
        stopping = threading.Event()
        server, threads = MailboxHost(
            ("127.0.0.1", 0),
            mailbox,
            outbox,
            bindings=(self.founder.binding("founder@host-a", 0),),
            directory=home,
        ).start(stopping)

        def stop() -> None:
            stopping.set()
            server.shutdown()
            server.server_close()
            for thread in threads:
                thread.join(5)

        self.addCleanup(stop)
        url = f"http://127.0.0.1:{server.server_address[1]}{INTAKE_PATH}"

        peer = self.directory("peer", lane)
        peer.membership.adopt(self.admit(self.founder, "founder@host-a"))
        peer.membership.adopt(self.admit(self.member, "bob@host-b"))
        peer.add(self.member.binding("bob@host-b", 0))
        receiving = Mailbox(
            self.root / "peer.sqlite",
            address="bob@host-b",
            signer=self.member.signer(0),
            directory=peer,
        )
        self.addCleanup(receiving.close)
        payload = text_payload("desde el otro host")
        wire = seal(
            signer=self.founder.signer(1),
            sender="founder@host-b",
            recipient="bob@host-b",
            author={
                "being_ref": self.founder.ref,
                "embodiment_id": self.founder.bodies[1],
            },
            payload=payload,
            scope="tribe",
        )
        with self.assertRaises(MailboxError) as refused:
            receiving.intake(wire, payload)
        self.assertEqual(refused.exception.code, "sender_address_unbound")
        # Its own statement and its sibling's; never another being's.
        self.assertEqual(peer.fetch(url), 2)
        self.assertEqual(
            peer.addresses_of(self.founder.ref),
            [
                "founder@host-a",
                "founder@host-b",
            ],
        )
        receipt = receiving.intake(wire, payload)
        self.assertEqual(receipt["receipt"]["state"], "entregado")
        # A sibling still holding an older statement does not replace the
        # address this host serves.
        stale = self.serve(bindings=[old])
        self.assertEqual(home.fetch(stale), 0)
        self.assertEqual(
            home.mailbox_key("founder@host-a"),
            ed25519_public(self.founder.seeds[self.founder.bodies[0]]),
        )

    def sibling_hosts(self, old: dict[str, Any]) -> Any:
        """Three hosts of one being. Host A changed hands; all start with `old`."""
        lane = Lane(self.founder)
        addresses = [f"founder@host-{name}" for name in "abc"]
        served = {
            addresses[0]: [self.founder.binding(addresses[0], 1)],
            addresses[1]: [self.founder.binding(addresses[1], 0)],
            addresses[2]: [self.founder.binding(addresses[2], 1)],
        }
        hosts: dict[str, LaneDirectory] = {}
        endpoints: dict[str, str] = {}
        for address in addresses:
            directory = self.directory(address, lane)
            directory.add(old)
            directory.add(served[address][0])
            directory.served = address
            directory.route = endpoints.get
            hosts[address] = directory
            endpoints[address] = self.serve(
                bindings=served[address],
                siblings=lambda directory=directory: directory.own_bindings(
                    self.founder.ref
                ),
            )
        return lane, hosts, endpoints

    def refresh(self, hosts: Any, endpoints: Any) -> None:
        for address, directory in hosts.items():
            for other in sorted(endpoints):
                if other != address:
                    directory.fetch(endpoints[other])

    def test_replaced_address_stops_circulating_between_siblings(self) -> None:
        """A relayed copy never keeps a handed-over address alive."""
        a, b, c = (f"founder@host-{name}" for name in "abc")
        old = self.founder.binding(a, 0)
        lane, hosts, endpoints = self.sibling_hosts(old)
        new_key, old_key = self.founder.public(1), self.founder.public(0)
        self.assertEqual(hosts[b].mailbox_key(a), old_key)
        holder = Mailbox(
            self.root / "holder.sqlite",
            address=a,
            signer=self.founder.signer(1),
            directory=hosts[a],
        )
        self.addCleanup(holder.close)
        hosts[a].add(self.founder.binding(c, 1))
        hosts[a].membership.adopt(self.admit(self.founder, a))
        # Before any reading nobody relays the address it only has on file.
        self.assertEqual(hosts[b].own_bindings(self.founder.ref), [])
        for order in ((a, b, c), (c, b, a), (b, a, c)):
            # A peer without routes, as every version before this one reads.
            peer = self.directory("peer-" + "-".join(x[-1] for x in order), lane)
            peer.add(old)
            clock = [0.0]
            outbox = Outbox(
                self.root / f"peer-{order[0]}-outbox.sqlite",
                sender=c,
                directory=peer,
                transport=lambda _to, wire, payload: holder.intake(wire, payload),
                clock=lambda clock=clock: clock[0],
            )
            self.addCleanup(outbox.close)
            payload = text_payload("quien atiende ahora")
            wire = seal(
                signer=self.founder.signer(1),
                sender=c,
                recipient=a,
                author={
                    "being_ref": self.founder.ref,
                    "embodiment_id": self.founder.bodies[1],
                },
                payload=payload,
                scope="we",
            )
            outbox.send(wire, payload)
            [pending] = outbox.deliver_due()
            self.assertEqual(pending["error"], "receipt_unverified")
            clock[0] += 400
            delivered = []
            for _ in range(3):
                self.refresh(hosts, endpoints)
                for address in order:
                    peer.fetch(endpoints[address])
                self.assertEqual(peer.mailbox_key(a), new_key)
                delivered += outbox.deliver_due()
                for host in hosts.values():
                    self.assertEqual(host.mailbox_key(a), new_key)
            # The same pending message, at the first reading.
            self.assertEqual([row["state"] for row in delivered], ["entregado"])

    def test_unconfirmed_address_is_withdrawn_and_returns(self) -> None:
        a, b, _c = (f"founder@host-{name}" for name in "abc")
        old = self.founder.binding(a, 0)
        _, hosts, endpoints = self.sibling_hosts(old)
        self.refresh(hosts, endpoints)
        relayed = [
            row["binding"]["address"] for row in hosts[b].own_bindings(self.founder.ref)
        ]
        self.assertIn(a, relayed)
        # While confirmed, a copy read elsewhere does not replace it.
        stale = self.serve(bindings=[old])
        self.assertEqual(hosts[b].fetch(stale), 0)
        self.assertEqual(hosts[b].mailbox_key(a), self.founder.public(1))
        # Its host does not answer: nothing to relay, mail still verifies.
        reached = endpoints[a]
        with patch.object(hosts[b], "_read", return_value={}):
            self.assertEqual(hosts[b].fetch(reached), 0)
        self.assertNotIn(
            a,
            [
                row["binding"]["address"]
                for row in hosts[b].own_bindings(self.founder.ref)
            ],
        )
        self.assertEqual(hosts[b].mailbox_key(a), self.founder.public(1))
        hosts[b].fetch(reached)
        self.assertTrue(hosts[b].confirmed(a))
        # Its host answers and no longer states it: withdrawn as well.
        endpoints[a] = self.serve(bindings=[])
        hosts[b].fetch(endpoints[a])
        self.assertFalse(hosts[b].confirmed(a))

    def test_relay_ends_with_the_route_that_confirmed_it(self) -> None:
        """Moved, gone or back: a statement is relayed only through its route."""
        a, b, _c = (f"founder@host-{name}" for name in "abc")
        previous, current = self.founder.binding(a, 0), self.founder.binding(a, 1)
        _, hosts, _ = self.sibling_hosts(previous)
        home = hosts[b]
        old_key, new_key = self.founder.public(0), self.founder.public(1)

        def relayed() -> list[dict[str, Any]]:
            return [
                row
                for row in home.own_bindings(self.founder.ref)
                if row["binding"]["address"] == a
            ]

        first = self.serve(bindings=[previous])
        second = self.serve(bindings=[current])
        routes: dict[str, str] = {a: first}
        home.route = routes.get
        home.fetch(first)
        self.assertEqual(relayed(), [previous])
        # The only route ends and nobody reads the endpoint again.
        del routes[a]
        self.assertEqual(relayed(), [])
        self.assertEqual(home.mailbox_key(a), old_key)
        # Without a confirmed statement a sibling's copy may teach the new one,
        # which is still not relayed, not even if the old route comes back.
        self.assertEqual(home.fetch(second), 1)
        self.assertEqual(home.mailbox_key(a), new_key)
        self.assertEqual(relayed(), [])
        routes[a] = first
        self.assertEqual(relayed(), [])
        # A route elsewhere counts from the reading of that endpoint.
        routes[a] = third = self.serve(bindings=[current])
        self.assertEqual(relayed(), [])
        home.fetch(third)
        self.assertEqual(relayed(), [current])
        # The old endpoint is now a copy: it neither replaces nor withdraws.
        self.assertEqual(home.fetch(first), 0)
        self.assertEqual(relayed(), [current])

    def test_we_send_needs_a_route_to_every_sibling(self) -> None:
        self.build(
            [
                self.admit(self.founder, "founder@host-a"),
                self.admit(self.member, "bob@host-b"),
            ],
            [self.policy],
        )
        self.world.add(self.founder.binding("founder@host-c", 1))
        integrator = self.channels["founder@host-a"]
        known = {"founder@host-b"}
        integrator.routed = known.__contains__
        send_id = str(uuid.uuid4())
        message = {
            "client_id": "c",
            "send_id": send_id,
            "thread_id": send_id,
            "text": "para mis otros cuerpos",
            "destination": {"kind": "we"},
        }
        with self.assertRaises(MailboxError) as refused:
            integrator.send(**message)
        self.assertEqual(refused.exception.code, "route_target_unreachable")
        # Nothing was committed for anyone, so nothing stays pending.
        self.assertEqual(integrator.outbox.recipients_of(send_id), [])
        self.assertEqual(self.mailboxes["founder@host-b"].messages(), [])
        self.send(self.channels["bob@host-b"], "para el ser")
        [row] = integrator.page(after=0, limit=10)
        with self.assertRaises(MailboxError) as refused:
            integrator.route_within_being(
                row["message"]["event_id"], to="founder@host-c"
            )
        self.assertEqual(refused.exception.code, "route_target_unreachable")
        # With the route, the same send reaches every sibling.
        known.add("founder@host-c")
        self.mailboxes["founder@host-c"] = self.mailbox_at("founder@host-c", 1)
        sent = integrator.send(**message)
        self.assertEqual(
            [(leg["recipient"], leg["state"]) for leg in sent["recipients"]],
            [("founder@host-b", "entregado"), ("founder@host-c", "entregado")],
        )

    def mailbox_at(self, address: str, index: int) -> Mailbox:
        mailbox = Mailbox(
            self.root / f"{address}.sqlite",
            address=address,
            signer=self.founder.signer(index),
            directory=self.world,
        )
        self.addCleanup(mailbox.close)
        return mailbox

    def test_forged_route_and_foreign_we_are_refused(self) -> None:
        self.build(
            [
                self.admit(self.founder, "founder@host-a"),
                self.admit(self.member, "bob@host-b"),
            ],
            [self.policy],
        )
        payload = text_payload("me hago pasar")
        foreign = seal(
            signer=self.member.signer(),
            sender="bob@host-b",
            recipient="founder@host-b",
            author={
                "being_ref": self.member.ref,
                "embodiment_id": self.member.bodies[0],
            },
            payload=payload,
            scope="we",
        )
        with self.assertRaises(MailboxError) as refused:
            self.mailboxes["founder@host-b"].intake(foreign, payload)
        self.assertEqual(refused.exception.code, "we_foreign_being")
        bogus = json.dumps(
            {
                "schema": "dm.mailbox.routed/v1",
                "original": {"wire": {"envelope": {}, "signature": "x"}, "payload": ""},
                "routed_by": {},
            }
        ).encode()
        own = seal(
            signer=self.founder.signer(),
            sender="founder@host-a",
            recipient="founder@host-b",
            author={
                "being_ref": self.founder.ref,
                "embodiment_id": self.founder.bodies[0],
            },
            payload=bogus,
            scope="we",
        )
        with self.assertRaises(MailboxError) as refused:
            self.mailboxes["founder@host-b"].intake(own, bogus)
        self.assertEqual(refused.exception.code, "routed_original_unverified")


class PublishedRemovalTests(World):
    """§4.1: nothing goes to whom a peer shows removed, and the sender sees it."""

    def setUp(self) -> None:
        super().setUp()
        self.published: list[Any] = []
        self.url = self.serve(
            bindings=[], membership=SimpleNamespace(records=lambda: self.published)
        )
        self.carol = self.admit(self.newcomer, "carol@host-c")
        self.build(
            [
                self.admit(self.founder, "founder@host-a"),
                self.admit(self.member, "bob@host-b", endpoint=self.url),
                self.carol,
            ],
            [self.policy],
        )
        self.registry_ = self.world.membership
        self.roster = self.registry_.homes(OUR_TRIBE)
        self.channel = self.channels["founder@host-a"]

    def removal(self, *, signed: bool) -> dict[str, Any]:
        other = seed("a-key-this-host-does-not-know")
        return sign_removal(
            tribe_ref=OUR_TRIBE,
            admission_id=self.carol["record"]["admission_id"],
            being_ref=self.newcomer.ref,
            signer=self.steward if signed else seed_signer(other),
            signer_public=self.steward_public if signed else ed25519_public(other),
            issued_at_ms=NOW,
        )

    def legs(self, sent: dict[str, Any]) -> dict[str, tuple[str, Any]]:
        found = self.channel.inspect(client_id="c", send_id=sent["send_id"])
        return {
            leg["recipient"]: (leg["state"], leg["last_error"])
            for leg in found["recipients"]
        }

    def host(self, *peers: str) -> MailboxHost:
        host = MailboxHost(
            ("127.0.0.1", 0),
            self.mailboxes["founder@host-a"],
            self.channel.outbox,
            directory=self.world,
            peers=peers,
        )
        self.world.expected = host.peer_endpoints
        return host

    def silent(self, *endpoints: str) -> Any:
        """These endpoints do not answer; all of them when none is named."""
        real = self.world._read

        def read(endpoint: str, timeout: float) -> dict[str, Any]:
            if not endpoints or endpoint in endpoints:
                raise MailboxError("publication_no_answer")
            return real(endpoint, timeout)

        return patch.object(self.world, "_read", side_effect=read)

    def waiting(self) -> dict[str, Any]:
        """A send whose recipients did not answer yet: it is due again now."""
        with patch.object(self.channel.outbox, "transport", side_effect=OSError):
            sent = self.send(self.channel, "noticia")
        self.channel.outbox._due.clear()
        return sent

    def carol_got(self) -> int:
        return len(self.mailboxes["carol@host-c"].messages())

    ENDED = ("fallo", "recipient_removal_published")

    def test_a_removal_not_adopted_ends_what_is_sent_to_that_member(self) -> None:
        self.published[:] = [self.removal(signed=False)]
        self.world.fetch(self.url)
        sent = self.send(self.channel, "noticia")
        self.assertEqual(
            self.legs(sent),
            {"bob@host-b": ("entregado", None), "carol@host-c": self.ENDED},
        )
        self.assertEqual(self.mailboxes["carol@host-c"].messages(), [])
        self.assertEqual(self.registry_.homes(OUR_TRIBE), self.roster)
        status = self.world.peer_readings(OUR_TRIBE)
        [row] = status["suspended"]
        self.assertEqual(row["being_ref"], self.newcomer.ref)
        [at] = row["published_at"]
        self.assertEqual((at["endpoint"], at["still_read"]), (self.url, True))
        self.assertEqual(status["not_adopted_count"], 1)
        self.assertTrue(status["not_adopted"][0]["record_id"].startswith("removal:"))

        # A peer that stops answering has not taken its removal back.
        with self.silent():
            self.world.fetch(self.url)
        self.assertEqual(self.world.held("carol@host-c"), self.ENDED[1])
        self.assertEqual(
            self.world.peer_readings(OUR_TRIBE)["unread"],
            [{"endpoint": self.url, "code": "publication_no_answer"}],
        )

        # It is no longer published: a new message goes out, the old one does not.
        self.published.clear()
        self.world.fetch(self.url)
        self.assertEqual(self.world.peer_readings(OUR_TRIBE)["suspended"], [])
        again = self.send(self.channel, "otra vez")
        self.channel.outbox.deliver_due()
        self.assertEqual(self.legs(again)["carol@host-c"], ("entregado", None))
        self.assertEqual(self.legs(sent)["carol@host-c"], self.ENDED)
        self.assertEqual(self.carol_got(), 1)

    def test_a_waiting_message_ends_when_a_removal_is_published_or_adopted(
        self,
    ) -> None:
        for signed, code in (
            (False, "recipient_removal_published"),
            (True, "recipient_removed"),
        ):
            with self.subTest(signed=signed):
                self.published.clear()
                self.world.fetch(self.url)
                sent = self.waiting()
                self.published[:] = [self.removal(signed=signed)]
                self.world.fetch(self.url)
                self.channel.outbox.deliver_due()
                self.assertEqual(self.legs(sent)["carol@host-c"], ("fallo", code))
                self.assertEqual(self.legs(sent)["bob@host-b"], ("entregado", None))
        self.assertNotIn(self.newcomer.ref, self.registry_.homes(OUR_TRIBE))
        self.assertEqual(self.carol_got(), 0)

    def reopened(self) -> LaneDirectory:
        """The same host after a restart: the same stores, nothing in memory."""
        self.world.close()
        self.registry_.close()
        lane = Lane(self.founder, self.member, self.newcomer)
        self.world = self.directory("world", lane, self.policy)
        self.registry_ = self.world.membership
        for address, being in (
            ("bob@host-b", self.member),
            ("carol@host-c", self.newcomer),
        ):
            self.world.add(being.binding(address, 0))
        self.channel.outbox.directory = self.world
        return self.world

    def test_a_restart_does_not_unlearn_a_removal(self) -> None:
        sent = self.waiting()
        self.published[:] = [self.removal(signed=False)]
        self.world.fetch(self.url)
        self.reopened()
        # Whoever publishes it does not answer now.
        with self.silent():
            self.host().refresh()
        self.channel.outbox.deliver_due()
        self.assertEqual(self.legs(sent)["carol@host-c"], self.ENDED)
        self.assertEqual(self.world.peer_readings(OUR_TRIBE)["not_read_yet"], [])
        # It still ends by itself, and stays ended after another restart.
        self.published.clear()
        self.host().refresh()
        self.assertIsNone(self.world.suspension(self.newcomer.ref, OUR_TRIBE))
        self.reopened()
        self.assertIsNone(self.world.suspension(self.newcomer.ref, OUR_TRIBE))

    def test_it_does_not_matter_who_answers_nor_when_it_is_known(self) -> None:
        """A route of the owner, whose signed address another endpoint relays."""
        second = self.serve(
            bindings=[], membership=SimpleNamespace(records=lambda: self.published)
        )
        relay = self.serve(bindings=[self.member.binding("bob@host-z", 0)])
        removal = self.removal(signed=False)

        def restart(*silent: str) -> None:
            self.reopened()
            self.world.route = {"bob@host-z": second}.get
            host = self.host(second, relay)
            with self.silent(self.url, *silent):
                host.refresh()

        # The removal, a restart, and then whose address it is.
        self.published[:] = [removal]
        restart(relay)
        self.assertEqual(self.world.held("carol@host-c"), self.ENDED[1])
        restart(second)
        self.assertEqual(self.world.held("carol@host-c"), self.ENDED[1])
        # Whose address it is, a restart, and then the removal.
        self.published.clear()
        restart()
        self.assertIsNone(self.world.held("carol@host-c"))
        self.published[:] = [removal]
        restart(relay)
        self.assertEqual(self.world.held("carol@host-c"), self.ENDED[1])
        restart(second, relay)
        sent = self.send(self.channel, "noticia")
        self.assertEqual(self.legs(sent)["carol@host-c"], self.ENDED)
        self.assertEqual(self.carol_got(), 0)

    def test_an_endpoint_no_longer_read_counts_until_all_were_read_after(
        self,
    ) -> None:
        moved_to = self.serve(bindings=[], membership=SimpleNamespace(records=list))
        others: list[Any] = []
        elsewhere = self.serve(
            bindings=[], membership=SimpleNamespace(records=lambda: others)
        )
        # The same home has another endpoint in a second tribe: both are read.
        self.registry_.pin([self.other_policy])
        self.registry_.adopt(
            self.admit(self.member, "bob@host-b", tribe=OTHER_TRIBE, endpoint=elsewhere)
        )
        host = self.host(moved_to)
        self.assertEqual(set(host.peer_endpoints()), {self.url, elsewhere, moved_to})
        host.refresh()  # all of them clean
        self.published[:] = [self.removal(signed=False)]
        host.refresh()
        self.assertEqual(self.world.held("carol@host-c"), self.ENDED[1])
        # It moves to an endpoint that was read clean before the removal.
        [old] = [r for r in self.registry_.members(OUR_TRIBE) if r["endpoint"]]
        others[:] = [
            sign_removal(
                tribe_ref=OUR_TRIBE,
                admission_id=old["admission_id"],
                being_ref=self.member.ref,
                signer=self.steward,
                signer_public=self.steward_public,
                issued_at_ms=NOW,
            ),
            self.admit(self.member, "bob@host-b", endpoint=moved_to),
        ]
        with self.silent(self.url, moved_to):
            host.refresh()
            host.refresh()
        self.assertEqual(set(host.peer_endpoints()), {moved_to, elsewhere})
        self.assertEqual(self.world.held("carol@host-c"), self.ENDED[1])
        [row] = self.world.peer_readings(OUR_TRIBE)["suspended"]
        self.assertEqual(
            [(at["endpoint"], at["still_read"]) for at in row["published_at"]],
            [(self.url, False)],
        )
        self.reopened()
        host = self.host()
        with self.silent(moved_to):
            host.refresh()
        self.assertEqual(self.world.held("carol@host-c"), self.ENDED[1])
        host.refresh()
        self.assertIsNone(self.world.held("carol@host-c"))
        self.reopened()
        self.assertIsNone(self.world.suspension(self.newcomer.ref, OUR_TRIBE))

    def test_a_route_taken_away_does_not_release_anything_by_itself(self) -> None:
        self.published[:] = [self.removal(signed=False)]
        extra = self.serve(
            bindings=[], membership=SimpleNamespace(records=lambda: self.published)
        )
        with self.silent(self.url):
            self.host(extra).refresh()
        self.published.clear()
        self.reopened()
        host = self.host()
        [row] = self.world.peer_readings(OUR_TRIBE)["suspended"]
        self.assertEqual([at["still_read"] for at in row["published_at"]], [False])
        with self.silent():
            host.refresh()
        self.assertEqual(self.world.held("carol@host-c"), self.ENDED[1])
        # The route comes back: it is read again, also before it answers.
        self.reopened()
        self.host(extra)
        [row] = self.world.peer_readings(OUR_TRIBE)["suspended"]
        self.assertEqual([at["still_read"] for at in row["published_at"]], [True])
        self.reopened()
        host = self.host()
        host.refresh()
        self.assertIsNone(self.world.held("carol@host-c"))

    def test_a_message_that_ended_is_not_revived_by_another_pass(self) -> None:
        outbox = self.channel.outbox
        self.published[:] = [self.removal(signed=False)]
        # One pass is sending when the removal is read and another pass runs.
        sent = self.waiting()
        real, shown = outbox.transport, []

        def slow(to: str, wire: Any, payload: bytes) -> Any:
            if to != "carol@host-c":
                return real(to, wire, payload)
            self.world.fetch(self.url)
            other = threading.Thread(target=outbox.deliver_due)
            other.start()
            other.join(10)
            shown.append(self.legs(sent)[to][0])
            raise OSError

        with patch.object(outbox, "transport", side_effect=slow):
            outbox.deliver_due()
        # The other pass left it alone: it was not shown as ended yet.
        self.assertEqual(shown, ["enviado"])
        outbox._due.clear()
        outbox.deliver_due()
        self.assertEqual(self.legs(sent)["carol@host-c"], self.ENDED)
        # One pass has listed the message when another one ends it.
        self.published.clear()
        self.world.fetch(self.url)
        sent = self.waiting()
        read, passes = outbox._store.read, []

        def listing(sql: str, *args: Any) -> Any:
            rows = read(sql, *args)
            if "ORDER BY rowid" in sql and not passes:
                passes.append(None)
                self.published[:] = [self.removal(signed=False)]
                self.world.fetch(self.url)
                outbox.deliver_due()
                self.published.clear()
                self.world.fetch(self.url)
                outbox._due.clear()
            return rows

        with patch.object(outbox._store, "read", side_effect=listing):
            outbox.deliver_due()
        self.assertEqual(self.legs(sent)["carol@host-c"], self.ENDED)
        self.assertEqual(self.carol_got(), 0)

    def test_a_member_that_moves_still_gets_what_was_waiting(self) -> None:
        sent = self.waiting()
        # The removal and the new admission, in one publication, and a delivery
        # that starts between the two.
        self.published[:] = [
            self.removal(signed=True),
            self.admit(self.newcomer, "carol@host-c"),
        ]
        adopt, passes = self.registry_.adopt, []

        def adopting(record: Any, **kwargs: Any) -> Any:
            if record is not None and not passes and "endpoint" in record["record"]:
                passes.append(threading.Thread(target=self.channel.outbox.deliver_due))
                passes[0].start()
                passes[0].join(0.3)
            return adopt(record, **kwargs)

        with patch.object(self.registry_, "adopt", side_effect=adopting):
            self.world.fetch(self.url)
        passes[0].join(10)
        self.assertNotEqual(
            self.registry_.admission_of(self.newcomer.ref, OUR_TRIBE)["admission_id"],
            self.carol["record"]["admission_id"],
        )
        self.assertEqual(self.legs(sent)["carol@host-c"], ("entregado", None))

    def test_a_send_never_misses_a_member_that_is_moving(self) -> None:
        self.published[:] = [
            self.removal(signed=True),
            self.admit(self.newcomer, "carol@host-c"),
        ]
        adopt, sends, sent = self.registry_.adopt, [], []

        def adopting(record: Any, **kwargs: Any) -> Any:
            receipt = adopt(record, **kwargs)
            if receipt is not None and not sends:  # the removal, just adopted
                self.assertNotIn(self.newcomer.ref, self.registry_.homes(OUR_TRIBE))
                sends.append(
                    threading.Thread(
                        target=lambda: sent.append(self.send(self.channel, "noticia"))
                    )
                )
                sends[0].start()
                sends[0].join(0.3)
            return receipt

        with patch.object(self.registry_, "adopt", side_effect=adopting):
            self.world.fetch(self.url)
        sends[0].join(10)
        self.assertEqual(
            self.legs(sent[0]),
            {
                "bob@host-b": ("entregado", None),
                "carol@host-c": ("entregado", None),
            },
        )

    def test_who_left_never_speaks_to_who_came_in_with_that_removal(self) -> None:
        [mine] = [
            row
            for row in self.registry_.members(OUR_TRIBE)
            if row["being_ref"] == self.founder.ref
        ]
        self.published[:] = [
            sign_removal(
                tribe_ref=OUR_TRIBE,
                admission_id=mine["admission_id"],
                being_ref=self.founder.ref,
                signer=self.steward,
                signer_public=self.steward_public,
                issued_at_ms=NOW,
            ),
            self.admit(Being("dave", ("delta",)), "dave@host-d"),
        ]
        settled, fetched = self.channel._settled, []

        @contextlib.contextmanager
        def then_it_changes() -> Any:
            with settled():
                yield
            if not fetched:  # as soon as the roster is let go
                fetched.append(
                    threading.Thread(target=self.world.fetch, args=(self.url,))
                )
                fetched[0].start()
                fetched[0].join(10)

        with patch.object(self.channel, "_settled", side_effect=then_it_changes):
            sent = self.send(self.channel, "noticia")
        homes = self.registry_.homes(OUR_TRIBE)
        self.assertNotIn(self.founder.ref, homes)
        self.assertIn("dave@host-d", homes.values())
        self.assertEqual(set(self.legs(sent)), {"bob@host-b", "carol@host-c"})
        with self.assertRaisesRegex(MailboxError, "sender_not_member"):
            self.send(self.channel, "otra")

    def test_a_refusal_by_the_other_side_is_tried_again(self) -> None:
        """It may not have adopted an admission yet: only a removal is final."""
        self.channel.outbox.clock = lambda: self.now
        self.now = 0.0
        with patch.object(
            self.channel.outbox,
            "transport",
            side_effect=MailboxError("recipient_not_member"),
        ):
            sent = self.send(self.channel, "noticia")
        self.assertEqual(
            set(self.legs(sent).values()), {("enviado", "recipient_not_member")}
        )
        self.now = 100.0
        self.channel.outbox.deliver_due()
        self.assertEqual(set(self.legs(sent).values()), {("entregado", None)})

    def test_a_removal_counts_in_its_own_tribe_alone(self) -> None:
        self.published[:] = [self.removal(signed=False)]
        self.registry_.pin([self.other_policy])
        for being, home in (
            (self.founder, "founder@host-a"),
            (self.newcomer, "carol@host-c"),
        ):
            self.registry_.adopt(self.admit(being, home, tribe=OTHER_TRIBE))
        self.world.fetch(self.url)
        self.assertEqual(self.world.held("carol@host-c"), self.ENDED[1])
        self.assertIsNone(self.world.held("carol@host-c", OTHER_TRIBE))

    def test_a_removal_counts_wherever_it_is_and_however_it_is_signed(self) -> None:
        body = self.removal(signed=False)["record"]
        filler: list[Any] = [None, {}, {"record": []}] * 1366  # past MAX_RECORDS
        self.published[:] = [
            *filler,
            {"record": {**body, "schema": "dm.tribe.removal/v2", "note": 1}},
        ]
        self.world.fetch(self.url)
        self.assertIsNotNone(self.world.suspension(self.newcomer.ref, OUR_TRIBE))
        status = self.world.peer_readings(OUR_TRIBE)
        self.assertEqual(len(status["not_adopted"]), 32)
        self.assertIn(
            "membership_publication_too_long",
            [row["code"] for row in status["not_adopted"]],
        )
        # A removal of another admission says nothing of the one held here.
        self.published[:] = [{"record": {**body, "admission_id": str(uuid.uuid4())}}]
        self.world.fetch(self.url)
        self.assertIsNone(self.world.suspension(self.newcomer.ref, OUR_TRIBE))

    def test_a_host_that_starts_reads_its_peers_before_it_sends(self) -> None:
        self.published[:] = [self.removal(signed=False)]
        host = MailboxHost(
            ("127.0.0.1", 0),
            self.mailboxes["founder@host-a"],
            self.channel.outbox,
            directory=self.world,
        )
        self.world.expected = host.peer_endpoints
        sent = self.send(self.channel, "noticia")
        waiting = ("enviado", "peers_not_read_yet")
        self.assertEqual(set(self.legs(sent).values()), {waiting})
        # The being's own bodies do not depend on the roster.
        ours = self.channel.send(
            client_id="c",
            send_id=str(uuid.uuid4()),
            thread_id=str(uuid.uuid4()),
            text="para mi",
            destination={"kind": "we"},
        )
        self.assertEqual(ours["state"], "entregado")
        host.refresh()
        self.channel.outbox.deliver_due()
        self.assertEqual(self.legs(sent)["bob@host-b"], ("entregado", None))
        self.assertEqual(
            self.legs(sent)["carol@host-c"],
            self.ENDED,
        )

    def test_a_peer_that_breaks_the_reading_does_not_hide_the_others(self) -> None:
        self.published[:] = [self.removal(signed=False)]
        host = MailboxHost(
            ("127.0.0.1", 0),
            self.mailboxes["founder@host-a"],
            self.channel.outbox,
            directory=self.world,
            peers=("http://broken.invalid",),
        )
        self.world.expected = host.peer_endpoints
        real = self.world._read

        def read(endpoint: str, timeout: float) -> dict[str, Any]:
            if "broken" in endpoint:
                raise RuntimeError("unforeseen")
            return real(endpoint, timeout)

        with patch.object(self.world, "_read", side_effect=read):
            host.refresh()
        status = self.world.peer_readings(OUR_TRIBE)
        self.assertEqual(
            status["unread"],
            [{"endpoint": "http://broken.invalid", "code": "RuntimeError"}],
        )
        self.assertEqual(status["not_read_yet"], [])
        self.assertEqual(len(status["suspended"]), 1)


class SeveralTribesTests(World):
    def test_being_in_two_tribes_has_independent_rosters_and_delivery(self) -> None:
        self.build(
            [
                self.admit(self.founder, "founder@host-a"),
                self.admit(self.member, "bob@host-b"),
                self.admit(self.member, "bob@host-b", tribe=OTHER_TRIBE),
                self.admit(self.newcomer, "carol@host-c", tribe=OTHER_TRIBE),
            ],
            [self.policy, self.other_policy],
        )
        registry = self.world.membership
        self.assertEqual(registry.tribes_of(self.member.ref), [OTHER_TRIBE, OUR_TRIBE])
        self.assertEqual(
            set(registry.homes(OUR_TRIBE)), {self.founder.ref, self.member.ref}
        )
        self.assertEqual(
            set(registry.homes(OTHER_TRIBE)), {self.member.ref, self.newcomer.ref}
        )
        bob = self.channels["bob@host-b"]
        ours = self.send(bob, "a nuestra tribu")
        self.assertEqual(
            [leg["recipient"] for leg in ours["recipients"]], ["founder@host-a"]
        )
        other = self.send(bob.for_tribe(OTHER_TRIBE), "a la otra tribu")
        self.assertEqual(
            [(leg["recipient"], leg["state"]) for leg in other["recipients"]],
            [("carol@host-c", "entregado")],
        )
        [row] = self.channels["carol@host-c"].page(after=0, limit=10)
        self.assertEqual(row["message"]["tribe_ref"], OTHER_TRIBE)
        [mail] = self.mailboxes["carol@host-c"].messages()
        self.assertEqual(mail["envelope"]["schema"], "dm.mailbox.envelope/v2")
        # Founder is not in the other tribe: it cannot speak there, and a forged
        # envelope naming that tribe is refused at intake.
        with self.assertRaises(MailboxError) as refused:
            self.channels["founder@host-a"].for_tribe(OTHER_TRIBE)
        self.assertEqual(refused.exception.code, "sender_not_member")
        wire, payload = self.envelope(
            self.founder, "founder@host-a", "carol@host-c", tribe=OTHER_TRIBE
        )
        with self.assertRaises(MailboxError) as refused:
            self.mailboxes["carol@host-c"].intake(wire, payload)
        self.assertEqual(refused.exception.code, "sender_not_member")
        # A v2 envelope to a recipient outside that tribe is refused too.
        wire, payload = self.envelope(
            self.member, "bob@host-b", "founder@host-a", tribe=OTHER_TRIBE
        )
        with self.assertRaises(MailboxError) as refused:
            self.mailboxes["founder@host-a"].intake(wire, payload)
        self.assertEqual(refused.exception.code, "recipient_not_member")

        # the steward removes Bob from the other tribe only.
        admission = registry.admission_of(self.member.ref, OTHER_TRIBE)
        registry.adopt(
            sign_removal(
                tribe_ref=OTHER_TRIBE,
                admission_id=admission["admission_id"],
                being_ref=self.member.ref,
                signer=self.steward,
                signer_public=self.steward_public,
                issued_at_ms=NOW + 9,
            )
        )
        with self.assertRaises(MailboxError) as refused:
            bob.for_tribe(OTHER_TRIBE)
        self.assertEqual(refused.exception.code, "sender_not_member")
        again = self.send(bob, "sigo en nuestra tribu")
        self.assertEqual(again["state"], "entregado")


class LegacyGroup:
    def __init__(self, count: int) -> None:
        self.rows: list[dict[str, Any]] = [
            {
                "inbox_sequence": sequence,
                "message": {
                    "event_id": str(uuid.uuid4()),
                    "being_ref": "dm:being:v1:" + "A" * 43,
                    "payload": {"body": {"text": f"mensaje {sequence}"}},
                },
            }
            for sequence in range(1, count + 1)
        ]

    def page(self, *, after: int, limit: int) -> list[dict[str, Any]]:
        return [row for row in self.rows if row["inbox_sequence"] > after][:limit]


class RebuildHistoryTests(Fixture):
    def test_rebuild_archives_every_message_and_imports_the_rest(self) -> None:
        legacy = LegacyGroup(7)
        stores = {}
        for name in ("records.sqlite", "envelopes.sqlite"):
            path = self.root / name
            path.write_bytes(os.urandom(512))
            stores[name] = path
        originals = {name: path.read_bytes() for name, path in stores.items()}

        class Open:
            def address_being(self, address: str) -> None:
                return None

        mailbox = Mailbox(
            self.root / "mailbox.sqlite",
            address="founder@host-a",
            signer=seed_signer(seed("mbx")),
            directory=Open(),  # type: ignore[arg-type]
            sequence_floor=4,
        )
        self.addCleanup(mailbox.close)
        # One message admitted after cutover was already imported before.
        mailbox.import_legacy(legacy.rows[4]["message"], 5)
        archive = self.root / "archive" / "tribe-v3"
        archive.parent.mkdir()
        receipt = archive_group_history(
            legacy=legacy,
            mailbox=mailbox,
            archive_dir=archive,
            store_files=stores,
            floor=4,
            page_limit=2,
        )
        self.assertEqual(receipt["rows"], 7)
        self.assertEqual((receipt["first_sequence"], receipt["last_sequence"]), (1, 7))
        self.assertEqual(receipt["imported_after_cutover"], 2)
        self.assertEqual(receipt["legacy_after"], 7)
        # The mailbox holds exactly the post-cutover messages, once each.
        imported = [m["legacy"]["event_id"] for m in mailbox.messages(after=0)]
        self.assertEqual(
            imported, [row["message"]["event_id"] for row in legacy.rows[4:]]
        )
        # The archive holds everything, read-only, and the originals are intact.
        history = ArchivedHistory(archive)
        self.assertEqual(
            [row["message"] for row in history.rows(after=0)],
            [row["message"] for row in legacy.rows],
        )
        self.assertEqual([r["inbox_sequence"] for r in history.rows(after=5)], [6, 7])
        for name, raw in originals.items():
            self.assertEqual(stores[name].read_bytes(), raw)
            self.assertEqual((archive / "stores" / name).read_bytes(), raw)
        for path in [archive, *archive.rglob("*")]:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o222, 0)
        sums = (archive / "SHA256SUMS").read_text()
        self.assertIn("history.jsonl", sums)
        # Repeating the rebuild verifies and returns the same receipt.
        self.assertEqual(
            archive_group_history(
                legacy=legacy,
                mailbox=mailbox,
                archive_dir=archive,
                store_files=stores,
                floor=4,
            ),
            receipt,
        )
        self.assertEqual(len(mailbox.messages(after=0)), 3)

    def tearDown(self) -> None:
        # Read-only archives must stay removable by the test's cleanup.
        for path in Path(self.tmp.name).rglob("*"):
            if path.is_dir():
                path.chmod(0o755)
        Path(self.tmp.name).chmod(0o755)


if __name__ == "__main__":
    unittest.main()
