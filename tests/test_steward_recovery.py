#!/usr/bin/env python3
"""Steward credential set and recovery by email (specs/tribe-membership.md §3.2).

- an active steward passkey adds another; the added one then signs admissions
  and removals, which every receiver adopts, also after restart;
- jointly, the new key's own signature plus the tribe's co-signer adds it;
  the new key alone, or the co-signer alone, is refused;
- a key can be retired by another active key, never the last one;
- recovery mails a single-use, short-lived link within rate limits, binds the
  registration to its challenge, holds the new key 24 hours with notices and a
  cancel link, and an active passkey can approve it at once;
- receipts never carry the address or a token.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import patch

from daimon_core.canonical import canonical_bytes
from daimon_matrix.mailbox import INTAKE_PATH, IntakeServer, LaneDirectory
from daimon_matrix.steward_passkey import (
    StewardKey,
    key_from_registration,
    signing_request,
    steward_entries,
)
from daimon_matrix.steward_passkey import main as passkey_main
from daimon_matrix.steward_recovery import (
    RecoveryError,
    StewardRecovery,
    mail_sender,
)
from daimon_matrix.tribe_membership import (
    CREDENTIAL_SCHEMA,
    MembershipError,
    MembershipRegistry,
    admission_body,
    co_sign,
    credential_body,
    policy_body,
    removal_body,
    with_steward,
)
from tests.passkey_fixtures import ORIGIN, RP_ID, SoftwareAuthenticator
from tests.test_tribe_membership import NOW, OUR_TRIBE, Being, Lane

HOUR = 3600 * 1000


def pinned(authenticator: SoftwareAuthenticator) -> StewardKey:
    return StewardKey.parse(
        key_from_registration(
            authenticator.register(), rp_id=authenticator.rp_id, origins=[ORIGIN]
        )
    )


def signed(
    key: StewardKey,
    authenticator: SoftwareAuthenticator,
    body: dict[str, Any],
) -> dict[str, Any]:
    request = signing_request(key, [(body["schema"], body)], issued_at_ms=NOW)
    entry = steward_entries(key, request, authenticator.sign_request(request))[0]
    return with_steward(body, entry)


class Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.phone = SoftwareAuthenticator(b"steward-phone")
        self.steward = pinned(self.phone)
        self.laptop = SoftwareAuthenticator(b"steward-laptop")
        self.second = pinned(self.laptop)
        self.founder = Being("founder", ("alpha",))
        self.bob = Being("bob", ("beta",))
        policy = policy_body(
            tribe_ref=OUR_TRIBE,
            steward_kid=self.steward.kid,
            co_signer_being_ref=self.founder.ref,
            issued_at_ms=NOW,
        )
        self.policy = self.co(signed(self.steward, self.phone, policy))

    def co(self, record: dict[str, Any]) -> dict[str, Any]:
        return co_sign(record, self.founder.bodies[0], self.founder.signer())

    def registry(self, name: str) -> MembershipRegistry:
        registry = MembershipRegistry(
            self.root / f"{name}.sqlite",
            steward=self.steward.published(),
            pinned=[self.policy],
            author_keys=lambda being: (
                {self.founder.bodies[0]: self.founder.public()}
                if being == self.founder.ref
                else {}
            ),
            clock=lambda: NOW,
        )
        self.addCleanup(registry.close)
        return registry

    def add(self, key: StewardKey) -> dict[str, Any]:
        return credential_body(
            tribe_ref=OUR_TRIBE,
            steward_kid=self.steward.kid,
            action="add",
            credential=key.published(),
            issued_at_ms=NOW,
        )

    def admission(self, being: Being, index: int) -> dict[str, Any]:
        return admission_body(
            tribe_ref=OUR_TRIBE,
            admission_id=str(uuid.UUID(int=index)),
            being_ref=being.ref,
            authority_manifest_hash=being.authority.manifest.digest,
            home=f"member{index}@host-{index}",
            endpoint=None,
            issued_at_ms=NOW,
        )


class CredentialSetTests(Fixture):
    def test_an_added_passkey_signs_and_receivers_adopt_it(self) -> None:
        source = self.registry("source")
        source.adopt(signed(self.steward, self.phone, self.add(self.second)))
        self.assertEqual(
            [key.kid for key in source.steward_keys()],
            [self.steward.kid, self.second.kid],
        )
        admission = self.co(
            signed(self.second, self.laptop, self.admission(self.bob, 1))
        )
        source.adopt(admission)
        self.assertTrue(source.is_member(self.bob.ref, OUR_TRIBE))
        removal = removal_body(
            tribe_ref=OUR_TRIBE,
            removal_id=str(uuid.UUID(int=2)),
            admission_id=str(uuid.UUID(int=1)),
            being_ref=self.bob.ref,
            issued_at_ms=NOW,
        )
        # Removal stays the steward's alone, with any of the steward's keys.
        source.adopt(signed(self.second, self.laptop, removal))
        self.assertFalse(source.is_member(self.bob.ref, OUR_TRIBE))
        # A receiver adopts the whole publication in one pass of adopt_all.
        receiver = self.registry("receiver")
        receipts, refusals = receiver.adopt_all(source.records(), source="peer")
        self.assertEqual((len(receipts), refusals), (3, []))
        receiver.close()
        restarted = self.registry("receiver")
        self.assertEqual(len(restarted.steward_keys()), 2)
        self.assertFalse(restarted.is_member(self.bob.ref, OUR_TRIBE))

    def test_joint_addition_needs_the_new_key_and_the_co_signer(self) -> None:
        registry = self.registry("source")
        body = self.add(self.second)
        alone = signed(self.second, self.laptop, body)
        with self.assertRaises(MembershipError) as refused:
            registry.adopt(alone)
        self.assertEqual(refused.exception.code, "membership_steward_unsigned")
        # The co-signer cannot add a key the steward does not hold.
        stranger = SoftwareAuthenticator(b"stranger")
        forged = signed(self.second, self.laptop, body)
        forged["signatures"]["steward"]["webauthn"].update(
            stranger.assert_challenge(
                bytes.fromhex(
                    signing_request(
                        self.second, [(CREDENTIAL_SCHEMA, body)], issued_at_ms=NOW
                    )["batch_sha256"]
                )
            )
        )
        with self.assertRaises(MembershipError):
            registry.adopt(self.co(forged))
        registry.adopt(self.co(alone))
        self.assertIn(self.second.kid, [key.kid for key in registry.steward_keys()])

    def test_retire_needs_an_active_key_and_never_the_last(self) -> None:
        registry = self.registry("source")
        registry.adopt(signed(self.steward, self.phone, self.add(self.second)))
        early = self.co(signed(self.second, self.laptop, self.admission(self.bob, 1)))
        registry.adopt(early)
        retire = credential_body(
            tribe_ref=OUR_TRIBE,
            steward_kid=self.steward.kid,
            action="retire",
            credential=self.second.published(),
            issued_at_ms=NOW + 1,
        )
        registry.adopt(signed(self.steward, self.phone, retire))
        self.assertEqual([k.kid for k in registry.steward_keys()], [self.steward.kid])
        carol = Being("carol", ("gamma",))
        late = self.co(signed(self.second, self.laptop, self.admission(carol, 3)))
        with self.assertRaises(MembershipError) as refused:
            registry.adopt(late)
        self.assertEqual(refused.exception.code, "membership_admission_unsigned")
        last = credential_body(
            tribe_ref=OUR_TRIBE,
            steward_kid=self.steward.kid,
            action="retire",
            credential=self.steward.published(),
            issued_at_ms=NOW + 2,
        )
        with self.assertRaises(MembershipError) as refused:
            registry.adopt(signed(self.steward, self.phone, last))
        self.assertEqual(refused.exception.code, "membership_steward_last_key")
        registry.close()
        # What was adopted before the retirement survives a restart.
        restarted = self.registry("source")
        self.assertTrue(restarted.is_member(self.bob.ref, OUR_TRIBE))
        self.assertEqual(len(restarted.steward_keys()), 1)

    def test_one_touch_retires_a_key_and_signs_its_removals_again(self) -> None:
        source = self.registry("source")
        source.adopt(signed(self.steward, self.phone, self.add(self.second)))
        carol = Being("carol", ("gamma",))
        for index, being in ((1, self.bob), (3, carol)):
            body = self.admission(being, index)
            source.adopt(self.co(signed(self.second, self.laptop, body)))
        removal = removal_body(
            tribe_ref=OUR_TRIBE,
            removal_id=str(uuid.UUID(int=2)),
            admission_id=str(uuid.UUID(int=1)),
            being_ref=self.bob.ref,
            issued_at_ms=NOW,
        )
        source.adopt(signed(self.second, self.laptop, removal))

        def write(name: str, value: Any) -> str:
            (self.root / name).write_text(json.dumps(value))
            return str(self.root / name)

        phone = write("phone.json", self.steward.published())
        laptop = write("laptop.json", self.second.published())

        def publish() -> str:
            return write(
                "bindings.json",
                {
                    "membership": source.records(),
                    "authorities": [self.founder.publication()],
                },
            )

        published = publish()

        def run(*argv: str) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = passkey_main(list(argv))
            return code, out.getvalue(), err.getvalue()

        def retire(*extra: str, key: str = phone) -> tuple[int, str, str]:
            return run(
                *("retire", "--key", key, "--retire", laptop),
                *("--pinned", phone, "--publication", published),
                *("--tribe-ref", OUR_TRIBE),
                *("--issued-at-ms", str(NOW + 5), *extra),
            )

        def schemas(output: str) -> list[str]:
            return [d["schema"].split(".")[2] for d in json.loads(output)["documents"]]

        code, output, named = retire()
        self.assertEqual(code, 0, named)
        self.assertEqual(schemas(output), ["steward-credential/v1", "removal/v1"])
        self.assertIn(f"member3@host-3 ({OUR_TRIBE}): NOT signed again", named)
        self.assertIn("removals: " + str(uuid.UUID(int=1)), named)
        self.assertEqual(len(schemas(retire("--with-admissions")[1])), 4)
        self.assertEqual(schemas(retire("--key-only")[1]), ["steward-credential/v1"])
        self.assertEqual(
            retire(key=laptop)[::2], (2, "steward_retire_needs_another_key\n")
        )
        with patch("daimon_matrix.steward_passkey.MAX_BATCH", 1):
            code, _, named = retire()
            self.assertEqual(code, 2)
            self.assertIn("--key-only signs the retirement alone", named)
            self.assertEqual(retire("--key-only")[0], 0)

        # One touch, and the host that gets the result keeps both decisions.
        request = json.loads(output)
        code, attached, named = run(
            *("attach", "--request", write("request.json", request)),
            *("--assertion", write("ok.json", self.phone.sign_request(request))),
        )
        self.assertEqual(code, 0, named)
        receipts, refusals = source.adopt_all(json.loads(attached))
        self.assertEqual((len(receipts), refusals), (2, []))
        self.assertEqual([k.kid for k in source.steward_keys()], [self.steward.kid])
        self.assertFalse(source.is_member(self.bob.ref, OUR_TRIBE))
        self.assertTrue(source.is_member(carol.ref, OUR_TRIBE))
        # Until the admissions are signed again too, it is not over.
        publish()
        check = ("check", "--pinned", phone, "--publication", published)
        code, _, named = run(*check)
        self.assertEqual(code, 1)
        self.assertIn(f"admission:{uuid.UUID(int=3)}: steward must sign", named)
        self.assertIn("6 records published, 2 pending", named)
        # A new host is told which admissions still need the steward.
        fresh = MembershipRegistry(
            None, steward=self.steward.published(), author_keys=source.author_keys
        )
        self.assertEqual(
            fresh.arrival([], source.records())[0],
            {f"admission:{uuid.UUID(int=n)}": ["steward"] for n in (1, 3)},
        )
        for index, being in ((1, self.bob), (3, carol)):
            body = self.admission(being, index)
            source.adopt(self.co(signed(self.steward, self.phone, body)))
        publish()
        self.assertEqual(run(*check)[0], 0)
        self.assertIn("6 records published, 0 pending", run(*check)[2])
        with patch("daimon_matrix.mailbox.PUBLICATION_BYTES", 100):
            code, _, named = run(*check)
            self.assertEqual(code, 1)
            self.assertIn("a host reads 100 at most", named)
        # A lost key is retired though the publication cannot be looked at.
        for text in ("{}", '{"membership": ['):
            published = write("bindings.json", {})
            Path(published).write_text(text)
            self.assertEqual(retire()[0], 2)
            self.assertEqual(
                schemas(retire("--key-only")[1]), ["steward-credential/v1"]
            )

    def test_a_large_publication_is_read_whole_or_its_failure_named(self) -> None:
        # One batch signs 50 admissions of a member, each one removed; every
        # record carries the whole batch.
        bodies = []
        for index in range(1, 101, 2):
            entered = self.admission(self.bob, index)
            entered["home"] = "bob@host-b"
            bodies += [
                entered,
                removal_body(
                    tribe_ref=OUR_TRIBE,
                    removal_id=str(uuid.UUID(int=index + 1)),
                    admission_id=entered["admission_id"],
                    being_ref=self.bob.ref,
                    issued_at_ms=NOW,
                ),
            ]
        request = signing_request(
            self.steward, [(b["schema"], b) for b in bodies], issued_at_ms=NOW
        )
        entries = steward_entries(
            self.steward, request, self.phone.sign_request(request)
        )
        records = [with_steward(b, e) for b, e in zip(bodies, entries, strict=True)]
        records[::2] = [self.co(record) for record in records[::2]]
        source, off = self.registry("source"), self.registry("off")
        for record in records:
            self.assertIsNotNone(source.adopt(record))
        self.assertIsNotNone(off.adopt(records[0]))
        self.assertGreater(len(canonical_bytes(source.records())), 1024 * 1024)

        directory = LaneDirectory(
            lane=Lane(self.founder),
            tribe_ref=OUR_TRIBE,
            bindings=[],
            clock=lambda: NOW,
            membership=off,
        )
        server = IntakeServer(("127.0.0.1", 0), {}, membership=source)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_address[1]}{INTAKE_PATH}"
        # What no reader could read is not served, and the reader knows why.
        with patch("daimon_matrix.mailbox.PUBLICATION_BYTES", 1024 * 1024):
            directory.fetch(url)
        self.assertEqual(directory.unread, {url: "publication_too_large"})
        self.assertTrue(off.is_member(self.bob.ref, OUR_TRIBE))
        directory.fetch(url)
        self.assertEqual(directory.unread, {})
        self.assertEqual(len(off.records()), 101)
        self.assertFalse(off.is_member(self.bob.ref, OUR_TRIBE))

    def test_credential_record_shape_is_closed(self) -> None:
        body = self.add(self.second)
        for change in ({"action": "replace"}, {"extra": 1}):
            with self.assertRaises(MembershipError):
                with_steward({**body, **change}, {"kid": "x", "signature": "y"})
        with self.assertRaises(MembershipError):
            credential_body(
                tribe_ref=OUR_TRIBE,
                steward_kid=self.steward.kid,
                action="add",
                credential=self.steward.published(),
                issued_at_ms=NOW,
            )


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> int:
        return self.now


class RecoveryTests(Fixture):
    def setUp(self) -> None:
        super().setUp()
        self.mails: list[tuple[str, str]] = []
        self.notices: list[str] = []
        self.clock = Clock()
        self.service = self.recovery()

    def recovery(self) -> StewardRecovery:
        service = StewardRecovery(
            self.root / "recovery",
            steward=self.steward.published(),
            tribe_ref=OUR_TRIBE,
            rp_id=RP_ID,
            origins=[ORIGIN],
            base_url=ORIGIN + "/firma-tribu",
            mail=lambda subject, text: self.mails.append((subject, text)),
            notify=self.notices.append,
            clock=self.clock,
        )
        self.addCleanup(service.close)
        return service

    def link(self, fragment: str) -> str:
        for _, text in reversed(self.mails):
            if "#" + fragment + "=" in text:
                return text.split("#" + fragment + "=", 1)[1].split()[0]
        raise AssertionError(fragment)

    def enroll(self, device: SoftwareAuthenticator) -> dict[str, Any]:
        self.service.request()
        token = self.link("alta")
        options = self.service.options(token)
        from daimon_core.canonical import unb64url

        registration = device.register(unb64url(options["challenge"]))
        registered = self.service.register(token, registration)
        confirmed = self.service.confirm(
            registered["pending_id"], device.sign_request(registered["pedido"])
        )
        return {**registered, **confirmed}

    def test_request_mails_a_single_use_link_within_rate_limits(self) -> None:
        self.assertEqual(self.service.request()["minutes"], 15)
        token = self.link("alta")
        self.assertIn(ORIGIN + "/firma-tribu/recuperar.html#alta=", self.mails[0][1])
        with self.assertRaises(RecoveryError) as limited:
            self.service.request()
        self.assertEqual(limited.exception.status, 429)
        self.clock.now += 61_000
        self.service.request()
        self.clock.now += 61_000
        self.service.request()
        self.clock.now += 61_000
        with self.assertRaises(RecoveryError):
            self.service.request()  # three per hour
        # The first link expires after 15 minutes.
        self.clock.now = NOW + 16 * 60 * 1000
        with self.assertRaises(RecoveryError) as expired:
            self.service.options(token)
        self.assertEqual(expired.exception.code, "recovery_link_invalid")

    def test_registration_answers_the_issued_challenge_once(self) -> None:
        from daimon_core.canonical import unb64url

        self.service.request()
        token = self.link("alta")
        options = self.service.options(token)
        with self.assertRaises(RecoveryError) as refused:
            self.service.register(token, self.laptop.register(b"\x01" * 32))
        self.assertEqual(refused.exception.code, "passkey_challenge_mismatch")
        registered = self.service.register(
            token, self.laptop.register(unb64url(options["challenge"]))
        )
        self.assertEqual(
            registered["pedido"]["documents"][0]["body"]["credential"],
            self.second.published(),
        )
        with self.assertRaises(RecoveryError) as used:
            self.service.options(token)
        self.assertEqual(used.exception.code, "recovery_link_invalid")

    def test_hold_notices_then_activation_and_joint_adoption(self) -> None:
        enrolled = self.enroll(self.laptop)
        self.assertEqual(enrolled["hold_until_ms"], NOW + 24 * HOUR)
        _, text = self.mails[-1]
        self.assertIn("cancelar=", text)
        self.assertIn("aprobar=" + enrolled["pending_id"], text)
        self.assertEqual(len(self.notices), 1)
        self.assertIn(self.second.kid, self.notices[0])
        self.service.tick()
        self.assertEqual(self.service.status()[0]["state"], "hold")
        self.clock.now += 24 * HOUR
        self.service.tick()
        self.assertEqual(self.service.status()[0]["state"], "active")
        self.assertIn(self.second.kid, self.service.active_keys())
        exported = json.loads((self.root / "recovery/credentials.json").read_bytes())
        added = exported["added"][0]
        self.assertTrue(added["needs_co_signature"])
        # Receivers accept it once CompAII co-signs (Nicolás and CompAII, §3.3).
        registry = self.registry("receiver")
        with self.assertRaises(MembershipError):
            registry.adopt(added["record"])
        registry.adopt(self.co(added["record"]))
        self.assertEqual(len(registry.steward_keys()), 2)

    def test_cancel_link_stops_the_hold(self) -> None:
        self.enroll(self.laptop)
        self.service.cancel(self.link("cancelar"))
        self.clock.now += 25 * HOUR
        self.service.tick()
        self.assertEqual(self.service.status()[0]["state"], "cancelled")
        self.assertNotIn(self.second.kid, self.service.active_keys())

    def test_an_active_passkey_approves_at_once(self) -> None:
        enrolled = self.enroll(self.laptop)
        approval = self.service.approval(enrolled["pending_id"])
        (pedido,) = approval["pedidos"]
        with self.assertRaises(RecoveryError):
            self.service.approve(
                enrolled["pending_id"], pedido, self.laptop.sign_request(pedido)
            )
        self.service.approve(
            enrolled["pending_id"], pedido, self.phone.sign_request(pedido)
        )
        self.assertEqual(self.service.status()[0]["approved_by"], self.steward.kid)
        exported = json.loads((self.root / "recovery/credentials.json").read_bytes())
        added = exported["added"][0]
        self.assertFalse(added["needs_co_signature"])
        registry = self.registry("receiver")
        registry.adopt(added["record"])
        self.assertEqual(len(registry.steward_keys()), 2)

    def test_joint_activation_and_private_receipts(self) -> None:
        enrolled = self.enroll(self.laptop)
        self.service.approve_joint(enrolled["pending_id"])
        self.assertEqual(self.service.status()[0]["approved_by"], "joint")
        receipts = (self.root / "recovery/receipts.jsonl").read_text()
        self.assertNotIn(self.link("alta"), receipts)
        for line in receipts.splitlines():
            self.assertNotIn("@", line)
        self.assertEqual(
            oct((self.root / "recovery").stat().st_mode & 0o777), oct(0o700)
        )

    def test_http_routes(self) -> None:
        import threading
        from http.server import ThreadingHTTPServer

        from daimon_matrix.steward_recovery import _Handler

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.recovery = self.service  # type: ignore[attr-defined]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"

        def post(path: str, value: Any) -> tuple[int, Any]:
            request = urllib.request.Request(
                base + path, data=json.dumps(value).encode(), method="POST"
            )
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    return response.status, json.loads(response.read())
            except urllib.error.HTTPError as error:
                with error:
                    return error.code, json.loads(error.read())

        self.assertEqual(post("/api/recuperar", {})[0], 200)
        self.assertEqual(
            post("/api/recuperar", {}), (429, {"error": "recovery_rate_limited"})
        )
        self.assertEqual(post("/api/cancelar", {"token": "x" * 40})[0], 410)
        self.assertEqual(post("/api/nada", {})[0], 404)


class MailTests(unittest.TestCase):
    def test_mail_reads_the_private_address_and_hides_failures(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            address = root / "address"
            address.write_text("steward@example.test\n")
            out = root / "sent.eml"
            send = mail_sender(
                [
                    sys.executable,
                    "-c",
                    "import sys; open(sys.argv[1],'wb').write(sys.stdin.buffer.read())",
                    str(out),
                ],
                sender="Daimon <daimon@example.test>",
                address_file=address,
            )
            send("Asunto", "Texto")
            sent = out.read_text()
            self.assertIn("To: steward@example.test", sent)
            self.assertIn("Subject: Asunto", sent)
            failing = mail_sender(
                [
                    sys.executable,
                    "-c",
                    "import sys; print('steward@example.test'); sys.exit(1)",
                ],
                sender="daimon@example.test",
                address_file=address,
            )
            with self.assertRaises(RecoveryError) as refused:
                failing("Asunto", "Texto")
            self.assertEqual(str(refused.exception), "recovery_mail_failed")


if __name__ == "__main__":
    unittest.main()
