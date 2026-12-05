#!/usr/bin/env python3
"""Passkey (WebAuthn) steward signatures (specs/tribe-membership.md §3.1).

- a registration from the signing page pins an ES256 or EdDSA passkey with its
  relying party and origins; the steward key id commits to all of them;
- one assertion over a batch signs the founder-pair policy and every admission;
  each record verifies alone and every receiver adopts it, also after restart;
- each forgery a verifier must catch is refused with a stable code, while a
  zero signature counter (synced passkeys) is accepted;
- removal by a passkey steward stays the steward's alone;
- the published conformance vectors verify, including a browser-produced one.
"""

from __future__ import annotations

import copy
import json
import unittest
import uuid
from pathlib import Path
from typing import Any

from daimon_matrix.canonical import b64url, unb64url
from daimon_matrix.steward_passkey import (
    EDDSA,
    ES256,
    PasskeyError,
    StewardKey,
    batch_challenge,
    key_from_registration,
    signing_request,
    steward_entries,
)
from daimon_matrix.tribe_membership import (
    MembershipError,
    MembershipRegistry,
    admission_body,
    co_sign,
    policy_body,
    removal_body,
    with_steward,
)
from tests.passkey_fixtures import ORIGIN, RP_ID, SoftwareAuthenticator
from tests.test_tribe_membership import NOW, OUR_TRIBE, Being

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "vectors/steward-passkey/v1"


def pinned(authenticator: SoftwareAuthenticator) -> StewardKey:
    return StewardKey.parse(
        key_from_registration(
            authenticator.register(), rp_id=authenticator.rp_id, origins=[ORIGIN]
        )
    )


class RegistrationTests(unittest.TestCase):
    def test_registration_pins_es256_and_eddsa_passkeys(self) -> None:
        for alg in (ES256, EDDSA):
            authenticator = SoftwareAuthenticator(b"steward", alg=alg)
            descriptor = key_from_registration(
                authenticator.register(), rp_id=RP_ID, origins=[ORIGIN]
            )
            self.assertEqual(descriptor["alg"], alg)
            self.assertEqual(descriptor["rp_id"], RP_ID)
            self.assertEqual(
                descriptor["credential_id"], b64url(authenticator.credential_id)
            )
            key = StewardKey.parse(descriptor)
            self.assertEqual(key.published(), descriptor)
            # The id commits to the relying party and the origins too.
            wider = StewardKey.parse(
                dict(descriptor, origins=[ORIGIN, "https://other." + RP_ID])
            )
            self.assertNotEqual(wider.kid, key.kid)

    def test_registration_ceremony_is_checked(self) -> None:
        authenticator = SoftwareAuthenticator(b"steward")
        cases: dict[str, tuple[dict[str, Any], str]] = {
            "wrong origin": (
                authenticator.register(origin="https://evil.example"),
                "passkey_origin_refused",
            ),
            "without user verification": (
                authenticator.register(flags=0x01),
                "passkey_user_not_verified",
            ),
            "an assertion instead": (
                dict(
                    authenticator.register(),
                    client_data_json=b64url(
                        authenticator.client_data("webauthn.get", b"\0" * 32, ORIGIN)
                    ),
                ),
                "passkey_ceremony_type",
            ),
            "another credential id": (
                dict(authenticator.register(), credential_id=b64url(b"other")),
                "passkey_credential_mismatch",
            ),
        }
        for name, (registration, code) in cases.items():
            with self.subTest(name), self.assertRaises(PasskeyError) as refused:
                key_from_registration(registration, rp_id=RP_ID, origins=[ORIGIN])
            self.assertEqual(refused.exception.code, code)
        with self.assertRaises(PasskeyError) as refused:
            key_from_registration(
                authenticator.register(), rp_id="other.example", origins=[ORIGIN]
            )
        self.assertEqual(refused.exception.code, "passkey_rp_mismatch")

    def test_descriptor_shape_is_closed(self) -> None:
        descriptor = pinned(SoftwareAuthenticator(b"steward")).published()
        assert isinstance(descriptor, dict)
        for broken in (
            dict(descriptor, origins=["https://elsewhere.example"]),
            dict(descriptor, origins=["http://" + RP_ID]),
            dict(descriptor, alg=EDDSA),
            dict(descriptor, extra=1),
            dict(descriptor, cose_key=b64url(b"\xa0")),
        ):
            with self.assertRaises(PasskeyError):
                StewardKey.parse(broken)


class OneTouchTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.authenticator = SoftwareAuthenticator(b"steward")
        self.steward = pinned(self.authenticator)
        self.founder = Being("founder", ("alpha",))
        self.members = [Being("bob", ("beta",)), Being("carol", ("gamma",))]
        self.bodies = [
            policy_body(
                tribe_ref=OUR_TRIBE,
                steward_kid=self.steward.kid,
                co_signer_being_ref=self.founder.ref,
                issued_at_ms=NOW,
            )
        ] + [
            admission_body(
                tribe_ref=OUR_TRIBE,
                admission_id=str(uuid.UUID(int=index + 1)),
                being_ref=being.ref,
                authority_manifest_hash=being.authority.manifest.digest,
                home=f"{name}@host-{name}",
                endpoint=None,
                issued_at_ms=NOW,
            )
            for index, (name, being) in enumerate(
                [
                    ("founder", self.founder),
                    ("bob", self.members[0]),
                    ("carol", self.members[1]),
                ]
            )
        ]
        self.request = signing_request(
            self.steward,
            [(body["schema"], body) for body in self.bodies],
            issued_at_ms=NOW,
        )
        self.assertion = self.authenticator.sign_request(self.request)

    def records(self, assertion: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        entries = steward_entries(
            self.steward, self.request, assertion or self.assertion
        )
        return [
            co_sign(
                with_steward(body, entry),
                self.founder.bodies[0],
                self.founder.signer(),
            )
            for body, entry in zip(self.bodies, entries, strict=True)
        ]

    def registry(self, name: str) -> MembershipRegistry:
        registry = MembershipRegistry(
            self.root / f"{name}.sqlite",
            steward=self.steward.published(),
            author_keys=lambda being: (
                {self.founder.bodies[0]: self.founder.public()}
                if being == self.founder.ref
                else {}
            ),
            clock=lambda: NOW,
        )
        self.addCleanup(registry.close)
        return registry

    def test_one_touch_signs_the_policy_and_every_admission(self) -> None:
        policy, *admissions = self.records()
        source = self.registry("source")
        source.pin([policy])
        receipts, refusals = source.adopt_all(admissions, source="application")
        self.assertEqual((len(receipts), refusals), (3, []))
        for being in (self.founder, *self.members):
            self.assertTrue(source.is_member(being.ref, OUR_TRIBE))
        # Every record verifies alone: a receiver adopts the publication.
        receiver = self.registry("receiver")
        receipts, refusals = receiver.adopt_all(source.records(), source="peer")
        self.assertEqual((len(receipts), refusals), (4, []))
        self.assertEqual(len(receiver.members(OUR_TRIBE)), 3)
        receiver.close()
        # On restart the stored records are verified again.
        restarted = self.registry("receiver")
        self.assertEqual(len(restarted.members(OUR_TRIBE)), 3)

    def test_founder_pair_still_required_with_a_passkey(self) -> None:
        entries = steward_entries(self.steward, self.request, self.assertion)
        policy = co_sign(
            with_steward(self.bodies[0], entries[0]),
            self.founder.bodies[0],
            self.founder.signer(),
        )
        registry = self.registry("source")
        registry.pin([policy])
        with self.assertRaises(MembershipError) as refused:
            registry.adopt(with_steward(self.bodies[1], entries[1]))
        self.assertEqual(refused.exception.code, "membership_admission_unsigned")
        # Another passkey (same credential id) cannot stand in for the steward.
        impostor = SoftwareAuthenticator(b"impostor")
        impostor.credential_id = self.authenticator.credential_id
        record = with_steward(self.bodies[1], copy.deepcopy(entries[1]))
        record["signatures"]["steward"]["webauthn"].update(
            impostor.assert_challenge(batch_challenge(self.request["batch"]))
        )
        record = co_sign(record, self.founder.bodies[0], self.founder.signer())
        with self.assertRaises(MembershipError) as refused:
            registry.adopt(record)
        self.assertEqual(refused.exception.code, "membership_admission_unsigned")

    def test_each_forgery_is_refused_with_a_stable_code(self) -> None:
        challenge = batch_challenge(self.request["batch"])
        body = self.bodies[1]
        good = steward_entries(self.steward, self.request, self.assertion)[1]

        def variant(**options: Any) -> dict[str, Any]:
            entry = copy.deepcopy(good)
            entry["webauthn"].update(
                self.authenticator.assert_challenge(
                    options.pop("challenge", challenge), **options
                )
            )
            return entry

        other = copy.deepcopy(good)
        other["webauthn"]["index"] = 2
        other_kid = copy.deepcopy(good)
        other_kid["webauthn"]["batch"]["steward_kid"] = "steward:" + "0" * 32
        stranger = SoftwareAuthenticator(b"stranger")
        cases: dict[str, tuple[Any, dict[str, Any], str]] = {
            "body changed after signing": (
                dict(body, home="mallory@host-m"),
                good,
                "passkey_document_not_in_batch",
            ),
            "index of another document": (body, other, "passkey_document_not_in_batch"),
            "batch for another key": (body, other_kid, "passkey_kid_mismatch"),
            "challenge of another batch": (
                body,
                variant(challenge=b"\1" * 32),
                "passkey_challenge_mismatch",
            ),
            "other origin": (
                body,
                variant(origin="https://evil.example"),
                "passkey_origin_refused",
            ),
            "cross-origin frame": (
                body,
                variant(crossOrigin=True),
                "passkey_origin_refused",
            ),
            "registration ceremony": (
                body,
                variant(kind="webauthn.create"),
                "passkey_ceremony_type",
            ),
            "other relying party": (
                body,
                variant(rp_id="evil.example"),
                "passkey_rp_mismatch",
            ),
            "user not present": (
                body,
                variant(flags=0x04),
                "passkey_user_not_present",
            ),
            "user not verified": (
                body,
                variant(flags=0x01),
                "passkey_user_not_verified",
            ),
            "other credential": (
                body,
                dict(
                    good,
                    webauthn=dict(
                        good["webauthn"],
                        **stranger.assert_challenge(challenge),
                    ),
                ),
                "passkey_credential_mismatch",
            ),
            "tampered signature": (
                body,
                dict(
                    good,
                    webauthn=dict(
                        good["webauthn"],
                        signature=b64url(
                            unb64url(good["webauthn"]["signature"])[:-1] + b"\0"
                        ),
                    ),
                ),
                "passkey_signature_invalid",
            ),
        }
        for name, (signed_body, entry, code) in cases.items():
            with self.subTest(name), self.assertRaises(PasskeyError) as refused:
                self.steward.check(body["schema"], signed_body, entry)
            self.assertEqual(refused.exception.code, code)
        # Counters are not compared: zero (synced passkeys) and any value pass.
        for counter in (0, 7, 0):
            self.steward.check(body["schema"], body, variant(counter=counter))

    def test_assertion_must_answer_this_request(self) -> None:
        other = dict(self.assertion, batch_sha256="0" * 64)
        with self.assertRaises(PasskeyError) as refused:
            steward_entries(self.steward, self.request, other)
        self.assertEqual(refused.exception.code, "passkey_challenge_mismatch")

    def test_removal_by_a_passkey_steward_is_the_stewards_alone(self) -> None:
        policy, *admissions = self.records()
        registry = self.registry("source")
        registry.pin([policy])
        registry.adopt_all(admissions)
        body = removal_body(
            tribe_ref=OUR_TRIBE,
            removal_id=str(uuid.UUID(int=99)),
            admission_id=self.bodies[2]["admission_id"],
            being_ref=self.bodies[2]["being_ref"],
            issued_at_ms=NOW + 1,
        )
        request = signing_request(
            self.steward, [(body["schema"], body)], issued_at_ms=NOW + 1
        )
        [entry] = steward_entries(
            self.steward, request, self.authenticator.sign_request(request)
        )
        removal = with_steward(body, entry)
        with self.assertRaises(MembershipError) as refused:
            registry.adopt(
                co_sign(removal, self.founder.bodies[0], self.founder.signer())
            )
        self.assertEqual(refused.exception.code, "membership_removal_not_steward")
        self.assertIsNotNone(registry.adopt(removal))
        self.assertFalse(registry.is_member(self.members[0].ref, OUR_TRIBE))


class ConformanceVectorTests(unittest.TestCase):
    def test_vectors_verify_or_fail_with_their_code(self) -> None:
        index = json.loads((VECTORS / "index.json").read_bytes())
        self.assertGreaterEqual(len(index["vectors"]), 10)
        for row in index["vectors"]:
            vector = json.loads((VECTORS / row["file"]).read_bytes())
            key = StewardKey.parse(vector["steward_key"])
            self.assertEqual(key.kid, vector["steward_kid"])
            with self.subTest(row["file"]):
                signed = vector["schema_signed"]
                if vector["expected"] == "valid":
                    key.check(signed, vector["body"], vector["steward"])
                    continue
                with self.assertRaises(PasskeyError) as refused:
                    key.check(signed, vector["body"], vector["steward"])
                self.assertEqual(refused.exception.code, vector["expected"])

    def test_browser_registration_and_assertion_verify(self) -> None:
        """Bytes produced by Chromium's WebAuthn virtual authenticator."""
        vector = json.loads(
            (VECTORS / "browser-virtual-authenticator.json").read_bytes()
        )
        descriptor = key_from_registration(
            vector["registration"], rp_id=vector["rp_id"], origins=[vector["origin"]]
        )
        self.assertEqual(descriptor, vector["steward_key"])
        key = StewardKey.parse(descriptor)
        records = []
        for document, entry in zip(
            vector["request"]["documents"],
            steward_entries(key, vector["request"], vector["assertion"]),
            strict=True,
        ):
            records.append(with_steward(document["body"], entry))
        self.assertEqual(len(records), len(vector["request"]["documents"]))


if __name__ == "__main__":
    unittest.main()
