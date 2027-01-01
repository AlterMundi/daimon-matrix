#!/usr/bin/env python3
"""What a member published for the tribe, read from its own host (#649).

Two hosts that share nothing but what each one publishes and adopts: the author's
serves its mailbox, and the reader asks it over HTTP.
"""

from __future__ import annotations

import contextlib
import copy
import http.server
import json
import threading
import time
import unittest
import uuid
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from daimon_core.canonical import canonical_bytes
from daimon_matrix import published_reading, synthetic_sources
from daimon_matrix.mailbox import (
    INTAKE_PATH,
    PUBLISHED_PATH,
    IntakeServer,
    LaneDirectory,
    Mailbox,
    MailboxError,
    _sign,
    seal,
    text_payload,
)
from daimon_matrix.published_reading import (
    DENIED,
    REQUEST_LIFE_MS,
    REQUEST_SCHEMA,
    PublishedReading,
)
from daimon_matrix.sources import SourceError, import_series_id
from daimon_matrix.tribe_membership import sign_removal
from daimon_matrix.weave import EventSigner
from tests.test_dm022_ledger import NOW, signing_descriptor
from tests.test_tribe_membership import OTHER_TRIBE, OUR_TRIBE, Being, Fixture, Lane


def identity(being: Being) -> Any:
    row = being.authority.manifest.value["embodiments"][0]
    label = row["embodiment_id"].removeprefix(f"embodiment:{being.name}-")
    seed = being.seeds[row["embodiment_id"]]
    return SimpleNamespace(
        state=being.authority.state,
        authority=being.authority,
        origin={
            "body_ref": row["body_ref"],
            "embodiment_id": row["embodiment_id"],
            "incarnation_id": row["incarnation_id"],
            "principal_id": f"{being.name}@{label}",
        },
        signer=EventSigner(signing_descriptor(seed)["key_id"], seed),
    )


class PublishedReadingTests(Fixture):
    AUTHOR = "bob@host-b"
    READER = "carol@host-c"

    def setUp(self) -> None:
        super().setUp()
        self.now = NOW
        beings = {"publisher": self.member, "receiver": self.newcomer}
        clock = patch.object(synthetic_sources, "NOW", NOW)
        clock.start()
        self.addCleanup(clock.stop)
        with patch.object(
            synthetic_sources, "_identity", lambda name: identity(beings[name])
        ):
            self.journey = synthetic_sources._Journey(self.root / "sources")
        # Neither host holds a ledger of the other, nor a grant: nothing but
        # what the tribe's membership and the mailboxes say.
        for registry in (
            self.journey.publisher_registry,
            self.journey.receiver_registry,
        ):
            registry.known_ledgers = {registry.local_me_id: registry.ledger}
            registry.disclosure_authorizer = None
            registry.clock = lambda: self.now
        self.urls: dict[str, str] = {}
        self.directories: dict[str, LaneDirectory] = {}
        self.mailboxes: dict[str, Mailbox] = {}
        self.sides: dict[str, PublishedReading] = {}
        hosts = (
            (self.AUTHOR, self.member, self.journey.publisher_registry, "publisher"),
            (self.READER, self.newcomer, self.journey.receiver_registry, "receiver"),
        )
        for address, being, registry, role in hosts:
            directory = self.directory(address, Lane(self.founder, being))
            directory.add(being.binding(address))
            directory.route = lambda to, found=directory: (
                found.membership.endpoints().get(to)
            )
            mailbox = Mailbox(
                self.root / f"{address}.sqlite",
                address=address,
                signer=being.signer(),
                directory=directory,
            )
            self.addCleanup(mailbox.close)
            side = PublishedReading(
                registry=registry,
                mailbox=mailbox,
                directory=directory,
                author={"being_ref": being.ref, "embodiment_id": being.bodies[0]},
                sign=being.signer(),
                event_signer=getattr(self.journey, role).signer,
                clock=lambda: self.now,
            )
            self.directories[address] = directory
            self.mailboxes[address] = mailbox
            self.sides[address] = side
            self.urls[address] = self.host(address, being, side)
        self.records = {
            address: self.admit(being, address, endpoint=self.urls[address])
            for address, being, _, _ in hosts
        }
        self.meet()

    def host(self, address: str, being: Being, side: Any) -> str:
        """The one server of a host, with its mailbox and this reading."""
        found: list[Any] = []

        class Server(IntakeServer):
            def __init__(server, listen: Any, _: Any, **more: Any) -> None:
                super().__init__(
                    listen, {address: self.mailboxes[address]}, reading=side, **more
                )
                found.append(server)

        with patch("tests.test_tribe_membership.IntakeServer", Server):
            url = self.serve(
                bindings=[being.binding(address)],
                authorities=[being.publication()],
            )
        self.servers = {**getattr(self, "servers", {}), address: found[0]}
        return url

    def meet(self) -> None:
        for directory in self.directories.values():
            for record in self.records.values():
                directory.membership.adopt(record)
            for url in self.urls.values():
                directory.fetch(url)

    def publish(self, classification: str = "tribe-shared") -> Any:
        journey = self.journey
        claim, _, _ = journey.claim(
            sequence=0, predecessor=None, action="assert", issued_at_ms=NOW
        )
        event, payload = journey.publish(claim, classification=classification)
        self.cursor()
        return event, payload

    def withdraw(self, event: Any, payload: Any) -> None:
        self.journey.publisher_registry.append_publication(
            {
                **copy.deepcopy(payload),
                "action": "tombstone",
                "classification": None,
                "consent": None,
                "content_ref": None,
                "issued_at_ms": NOW + 2,
                "license": None,
                "previous_publication_event_hash": event["content_hash"],
                "previous_publication_event_id": event["event_id"],
                "provenance_manifest_ref": None,
                "publication_sequence": 1,
                "reason": "withdrawn by its author",
            },
            signer=self.journey.publisher.signer,
        )
        self.cursor()

    def cursor(self) -> None:
        self.journey.publisher_registry.create_cursor(
            self.journey.selector, signer=self.journey.publisher.signer
        )

    def read(self, member: Being | None = None) -> dict[str, Any]:
        being = self.member if member is None else member
        return self.sides[self.READER].read(being.ref, str(uuid.uuid4()))

    def request(self, **changes: Any) -> dict[str, Any]:
        being = changes.pop("signed_by", self.newcomer)
        body = {
            "schema": REQUEST_SCHEMA,
            "request_id": str(uuid.uuid4()),
            "from": self.READER,
            "to": self.AUTHOR,
            "author": {
                "being_ref": self.newcomer.ref,
                "embodiment_id": self.newcomer.bodies[0],
            },
            "tribe_ref": OUR_TRIBE,
            "expires_at_ms": self.now + REQUEST_LIFE_MS,
            "selector": None,
            "continuation": None,
            **changes,
        }
        return {
            "request": body,
            "signature": _sign(being.signer(), body["schema"], body),
        }

    def answered(self, request: Any) -> tuple[int, dict[str, Any]]:
        """What crosses HTTP from the author's host."""
        return published_reading._post(
            self.urls[self.AUTHOR], canonical_bytes(request), time.monotonic() + 30
        )

    # --- what is published arrives, and its withdrawal too

    def test_a_publication_and_its_withdrawal_arrive_in_quarantine(self) -> None:
        event, payload = self.publish()
        found = self.read()
        self.assertEqual((found["state"], found["reason"]), ("read", None))
        [source] = found["sources"]
        [publication] = source["publications"]
        self.assertEqual(publication["publication_id"], payload["publication_id"])
        self.assertEqual(source["not_offered"], [])
        self.assertEqual(publication["outcome"], "admitted-to-quarantine")
        registry = self.journey.receiver_registry
        status = registry.status(self.journey.selector)
        self.assertEqual(status["publications"][0]["event_id"], event["event_id"])
        self.assertEqual(status["eligible_claimants"], [])
        self.assertEqual(
            registry.cas.get(payload["content_ref"]),
            b"bounded inert synthetic public knowledge",
        )
        # Nothing new, nothing told; and nothing of it is in any mailbox.
        self.assertEqual(self.read()["sources"][0]["publications"], [])
        offered_at, self.now = self.now, self.now + 1000
        self.withdraw(event, payload)
        ended = {
            "publication_id": payload["publication_id"],
            "source_uri": payload["source_uri"],
            "change": "withdrawn",
            "last_offered_at_ms": offered_at,
            "noticed_at_ms": self.now,
        }
        for _ in range(2):
            [source] = self.read()["sources"]
            self.assertEqual(source["publications"], [])
            self.assertEqual(source["not_offered"], [ended])
            self.assertEqual(source["last_whole_reading_ms"], self.now)
            self.now += 1000
        self.assertEqual(self.decision(payload)["decision"], "rejected")
        for mailbox in self.mailboxes.values():
            self.assertEqual(mailbox.messages(), [])

    def test_several_pages_arrive_whole_or_are_told_as_left(self) -> None:
        self.publish()
        journey = self.journey
        claim = next(
            event
            for event in journey.publisher_registry._events()
            if event["payload"].get("action") == "assert"
        )
        for n in (2, 3):
            journey.publish(
                claim,
                classification="tribe-shared",
                source_uri=f"hmk://dm081-synthetic/chapters/{n}",
            )
        self.cursor()
        with (
            patch.object(published_reading, "ITEMS", 1),
            patch.object(published_reading, "PAGES", 2),
        ):
            [source] = self.read()["sources"]
        self.assertEqual(
            (source["state"], source["reason"], len(source["publications"])),
            ("not_read", "more_another_day", 2),
        )
        self.assertEqual(
            (source["not_offered"], source["last_whole_reading_ms"]), (None, None)
        )
        with patch.object(published_reading, "ITEMS", 1):
            [source] = self.read()["sources"]
            self.assertEqual((source["state"], source["reason"]), ("read", None))
            self.assertEqual(len(source["publications"]), 1)
            status = journey.receiver_registry.status(journey.selector)
            self.assertEqual(
                [row["state"] for row in status["publications"]], ["published"] * 3
            )
            # And what was had already writes nothing, in however many pages.
            before = len(journey.receiver_registry._events())
            self.assertEqual(self.read()["sources"][0]["publications"], [])
            self.assertEqual(len(journey.receiver_registry._events()), before)

    def decision(self, payload: Any) -> Any:
        """What the reader decided last about a publication."""
        registry = self.journey.receiver_registry
        series = import_series_id(self.newcomer.ref, payload["publication_id"])
        return registry._import_lanes(registry._events())[series].current["payload"]

    def asked_for(self, selector: Any = None) -> dict[str, Any]:
        """A genuine request for one source, as the reader makes it."""
        return self.request(selector=selector or self.journey.selector)

    def claim(self, sequence: int, predecessor: Any, action: str) -> Any:
        event, _, _ = self.journey.claim(
            sequence=sequence,
            predecessor=predecessor,
            action=action,
            issued_at_ms=NOW + 3 + sequence,
        )
        self.cursor()
        return event

    def test_a_withdrawal_is_for_the_tribe_and_carries_no_content(self) -> None:
        event, payload = self.publish()
        self.withdraw(event, payload)
        own = self.sides[self.AUTHOR].read(self.member.ref, str(uuid.uuid4()))
        self.assertEqual(
            (own["sources"], own["withheld"]), ([self.journey.selector], [])
        )
        # Who never had it can read the source, and there is nothing to bring.
        [source] = self.read()["sources"]
        self.assertEqual(
            (source["state"], source["publications"], source["not_offered"]),
            ("read", [], []),
        )
        self.assertEqual(self.journey.receiver_registry._events(), [])
        answer = self.answered(self.asked_for())[1]["answer"]
        self.assertEqual(answer["page"]["items"], [])
        [row] = answer["page"]["responder_cursor"]["publication_pages"][0]["page"][
            "rows"
        ]
        self.assertEqual(
            (row["publication_id"], row["state"]),
            (payload["publication_id"], "tombstoned"),
        )
        sent = json.dumps(answer)
        for told in (payload["source_uri"], payload["content_ref"]["content_id"]):
            self.assertNotIn(told, sent)

    def test_a_withdrawal_leaves_the_rest_of_its_source_readable(self) -> None:
        event, payload = self.publish()
        claim = self.journey.publisher_registry._event(
            payload["publisher_claim_event_id"]
        )
        _, other = self.journey.publish(
            claim,
            classification="tribe-shared",
            source_uri="hmk://dm081-synthetic/chapters/2",
        )
        self.cursor()
        self.read()
        self.withdraw(event, payload)
        [source] = self.read()["sources"]
        self.assertEqual(
            [row["publication_id"] for row in source["not_offered"]],
            [payload["publication_id"]],
        )
        self.assertEqual(self.decision(other)["decision"], "quarantined")

    def test_who_had_it_is_told_though_its_claim_was_taken_back_too(self) -> None:
        event, payload = self.publish()
        self.read()
        self.withdraw(event, payload)
        claim = self.journey.publisher_registry._event(
            payload["publisher_claim_event_id"]
        )
        self.claim(1, claim, "retract")
        [source] = self.read()["sources"]
        self.assertEqual(source["reason"], None)
        self.assertEqual(
            [row["change"] for row in source["not_offered"]], ["withdrawn"]
        )

    def test_only_a_whole_reading_says_that_something_is_gone(self) -> None:
        event, payload = self.publish()
        self.read()
        read_at, self.now = self.now, self.now + 1000
        self.withdraw(event, payload)
        side = self.sides[self.READER]
        ask = side._ask

        def says(change: Any) -> Any:
            def changed(*args: Any, **what: Any) -> Any:
                answer = ask(*args, **what)
                if what.get("selector") is not None:
                    change(answer)
                return answer

            return patch.object(side, "_ask", changed)

        def denied(answer: Any) -> None:
            raise published_reading.NotRead("not_readable")

        def another_source(answer: Any) -> None:
            answer["page"]["request_event_id"] = str(uuid.uuid4())

        cases = {
            "invalid_answer": lambda answer: answer.update(closes=False),
            "not_readable": denied,
        }

        def not_a_page(answer: Any) -> None:
            del answer["page"]["continuation"]

        more = [("invalid_answer", each) for each in (another_source, not_a_page)]
        for reason, change in [*cases.items(), *more]:
            with says(change):
                [source] = self.read()["sources"]
            self.assertEqual((source["state"], source["reason"]), ("not_read", reason))
            self.assertEqual(
                (source["not_offered"], source["last_whole_reading_ms"]),
                (None, read_at),
            )
            self.assertEqual(self.decision(payload)["decision"], "quarantined")
        [source] = self.read()["sources"]
        self.assertEqual(len(source["not_offered"]), 1)

    def test_what_is_no_longer_offered_is_not_used_until_it_is_again(self) -> None:
        _, payload = self.publish()
        self.read()
        registry = self.journey.receiver_registry
        signer = self.journey.receiver.signer
        policy = registry.cas.put_json({"mode": "test"}, "application/json")
        now = self.decision(payload)
        promoted = {
            **now,
            "decision": "promoted",
            "decision_sequence": 1,
            "policy_ref": policy,
            "previous_decision_event_id": next(
                event["event_id"]
                for event in registry._events()
                if event["payload"] == now
            ),
            "reason_codes": ["promoted:policy-and-review-satisfied"],
            "target_memory_category": "external-reference",
        }
        registry.append_import_decision(promoted, signer=signer)
        identifier = payload["publication_id"]
        self.assertTrue(registry.promotion_projection(identifier)["active"])
        # The author offers it no more, and says nothing of having withdrawn it.
        with patch.object(
            self.journey.publisher_registry, "_disclosure_allowed", return_value=False
        ):
            [source] = self.read()["sources"]
        self.assertEqual(
            [row["change"] for row in source["not_offered"]], ["not_offered"]
        )
        with self.assertRaises(SourceError) as error:
            registry.promotion_projection(identifier)
        self.assertEqual(error.exception.code, "source_projection_not_promoted")
        with self.assertRaises(SourceError) as error:
            registry.promote(
                publication_identifier=identifier,
                policy_ref=policy,
                evidence_snapshot_ref=policy,
                signer=signer,
            )
        self.assertEqual(error.exception.code, "source_import_not_quarantined")
        # What comes back comes to quarantine, as the first time.
        [source] = self.read()["sources"]
        self.assertEqual((len(source["publications"]), source["not_offered"]), (1, []))
        self.assertEqual(self.decision(payload)["decision"], "quarantined")

    def test_a_claim_without_a_publication_is_not_named(self) -> None:
        _, payload = self.publish()
        request = self.asked_for()
        claim = self.journey.publisher_registry._event(
            payload["publisher_claim_event_id"]
        )
        later = self.claim(1, claim, "assert")
        answer = self.answered(request)
        self.assertEqual(answer, DENIED)
        listed = self.answered(self.request())
        self.assertEqual(listed[1]["answer"]["sources"], [])
        self.assertNotIn(later["event_id"], json.dumps([answer, listed]))

    def test_what_changes_while_the_page_is_made_does_not_go_out(self) -> None:
        event, payload = self.publish()
        side, request = self.sides[self.AUTHOR], self.asked_for()
        page = side._page

        def while_made(change: Any) -> Any:
            def made(body: Any) -> Any:
                found = page(body)
                change()
                return found

            return patch.object(side, "_page", made)

        with while_made(lambda: self.withdraw(event, payload)):
            self.assertEqual(self.answered(request), DENIED)
        with while_made(
            lambda: self.directories[self.AUTHOR].membership.adopt(
                self.removal(self.newcomer, self.records[self.READER])
            )
        ):
            self.assertEqual(self.answered(self.request()), DENIED)

    def test_who_is_removed_is_not_told_either_why_it_failed(self) -> None:
        self.publish()

        def failed(body: Any) -> Any:
            self.directories[self.AUTHOR].membership.adopt(
                self.removal(self.newcomer, self.records[self.READER])
            )
            raise SourceError("source_diff_item_too_large")

        with patch.object(self.sides[self.AUTHOR], "_page", failed):
            self.assertEqual(self.answered(self.request()), DENIED)

    def test_a_refused_reading_leaves_nothing_to_do_behind(self) -> None:
        self.publish()
        directory = self.directories[self.AUTHOR]
        self.newcomer.enroll("delta")
        row = {"being_ref": self.newcomer.ref}
        row["embodiment_id"] = next(
            body for body in self.newcomer.bodies if body.endswith("delta")
        )
        self.assertEqual(self.answered(self.request(author=row)), DENIED)
        self.assertFalse(directory.wants_refresh())
        payload = text_payload("hola")
        wire = seal(
            signer=self.newcomer.signer(),
            sender=self.READER,
            recipient=self.AUTHOR,
            author=row,
            payload=payload,
            scope="tribe",
            tribe_ref=OUR_TRIBE,
        )
        with self.assertRaises(MailboxError):
            self.mailboxes[self.AUTHOR].intake(wire, payload)
        self.assertTrue(directory.wants_refresh())

    def test_what_does_not_fit_one_day_has_its_turn_another(self) -> None:
        side = self.sides[self.READER]
        names = [f"{n:02}" + "A" * 41 for n in range(33)]
        listed = [
            {"source_core_hash": name, "source_id": f"dm:source:v0:{name}"}
            for name in names
        ]

        def ask(*_: Any, selector: Any = None, **__: Any) -> Any:
            if selector is not None:
                raise SourceError("x")
            return {"sources": listed}

        reached = set()
        with patch.object(side, "_ask", ask):
            for day in range(40):
                found = side.read(
                    self.member.ref, str(uuid.uuid5(uuid.NAMESPACE_OID, str(day)))
                )
                reached |= {
                    row["source_id"]
                    for row in found["sources"]
                    if row["reason"] != "more_another_day"
                }
        self.assertEqual(len(reached), len(listed))

    def test_it_still_reads_after_its_author_changed_its_bodies(self) -> None:
        event, _ = self.publish()
        self.member.enroll("delta")
        self.servers[self.AUTHOR].authorities = [self.member.publication()]
        for directory in self.directories.values():
            directory.fetch(self.urls[self.AUTHOR])
        [source] = self.read()["sources"]
        self.assertEqual(source["reason"], None)
        self.assertEqual(len(source["publications"]), 1)
        # A removed author is still the author of what it gave, after a restart.
        self.directories[self.READER].membership.adopt(
            self.removal(self.member, self.records[self.AUTHOR])
        )
        again = self.directory(self.READER, Lane(self.founder, self.newcomer))
        self.journey.receiver_registry.member_authority = again.authority_history
        status = self.journey.receiver_registry.status(self.journey.selector)
        self.assertEqual(status["publications"][0]["event_id"], event["event_id"])

    def test_of_itself_a_being_sees_what_others_can_read(self) -> None:
        self.publish()
        own = self.sides[self.AUTHOR].read(self.member.ref, str(uuid.uuid4()))
        self.assertEqual(own["state"], "own")
        self.assertEqual(own["sources"], [self.journey.selector])
        self.assertEqual(own["withheld"], [])

    def test_a_page_that_names_no_cursor_lands_only_by_here(self) -> None:
        self.publish()
        self.read()
        registry = self.journey.receiver_registry
        page = self.answered(self.asked_for())[1]["answer"]["page"]
        preview = registry.incoming(page, whole=True)
        for attempt in (
            lambda: registry.incoming(page),
            lambda: registry.pull(
                operation_id=str(uuid.uuid4()),
                bundle=page,
                preview=preview,
                signer=self.journey.receiver.signer,
            ),
        ):
            with self.assertRaises(SourceError) as error:
                attempt()
            self.assertEqual(error.exception.code, "source_incoming_cursor_stale")

    # --- who may read, and what

    def test_only_a_member_of_now_reads_and_the_denial_says_nothing(self) -> None:
        self.publish()
        status, value = self.answered(self.request())
        self.assertEqual(status, 200)
        self.assertEqual(value["answer"]["sources"], [self.journey.selector])
        stranger = Being("dave", ("omega",))
        other = {
            "source_core_hash": "A" * 43,
            "source_id": "dm:source:v0:" + "A" * 43,
        }
        refused = {
            "signed by another": self.request(signed_by=self.founder),
            "another names itself": self.request(
                author={
                    "being_ref": self.founder.ref,
                    "embodiment_id": self.founder.bodies[0],
                }
            ),
            "not a member": self.request(
                signed_by=stranger,
                author={"being_ref": stranger.ref, "embodiment_id": stranger.bodies[0]},
                **{"from": "dave@host-d"},
            ),
            "another tribe": self.request(tribe_ref=OTHER_TRIBE),
            "another mailbox": self.request(to="founder@host-a"),
            "expired": self.request(expires_at_ms=self.now - 1),
            "asked for too long": self.request(expires_at_ms=self.now + 86_400_000),
            "a source that is not there": self.asked_for(other),
        }
        wires = {canonical_bytes(self.answered(each)[1]) for each in refused.values()}
        self.assertEqual(wires, {canonical_bytes(DENIED[1])})
        for name, each in refused.items():
            self.assertEqual(self.answered(each)[0], 403, name)
        good = self.asked_for()
        self.assertEqual(self.answered(good)[0], 200)
        self.directories[self.AUTHOR].membership.adopt(
            self.removal(self.newcomer, self.records[self.READER])
        )
        self.assertEqual(self.answered(good), DENIED)
        self.assertEqual(self.read()["reason"], "not_readable")

    def removal(self, being: Being, admission: Any) -> Any:
        return sign_removal(
            tribe_ref=OUR_TRIBE,
            being_ref=being.ref,
            admission_id=admission["record"]["admission_id"],
            signer=self.steward,
            signer_public=self.steward_public,
            issued_at_ms=NOW + 1,
        )

    def test_a_member_that_is_suspended_reads_nothing_nor_is_read(self) -> None:
        self.publish()
        with patch.object(
            self.directories[self.AUTHOR], "held", return_value="removal_published"
        ):
            self.assertEqual(self.answered(self.request()), DENIED)
        with patch.object(
            self.directories[self.READER], "held", return_value="removal_published"
        ):
            self.assertEqual(self.read()["reason"], "removal_published")

    def test_who_is_in_two_tribes_serves_nothing_by_here(self) -> None:
        self.publish()
        registry = self.directories[self.AUTHOR].membership
        registry.pin([self.other_policy])
        registry.adopt(self.admit(self.member, self.AUTHOR, tribe=OTHER_TRIBE))
        self.assertEqual(self.answered(self.request()), DENIED)
        own = self.sides[self.AUTHOR].read(self.member.ref, str(uuid.uuid4()))
        self.assertEqual(own["reason"], "not_in_one_tribe")

    def reader_publishes(self) -> Any:
        """The reader has something of its own in the source it asks about."""
        journey = self.journey
        roles = ("publisher", "publisher_cas", "publisher_registry")
        before = {name: getattr(journey, name) for name in roles}
        for name in roles:
            other = name.replace("publisher", "receiver")
            setattr(journey, name, getattr(journey, other))
        try:
            return self.publish()
        finally:
            for name, value in before.items():
                setattr(journey, name, value)

    def heard(self, between: Any = lambda count: None) -> tuple[Any, list[Any]]:
        asked: list[Any] = []
        post = published_reading._post

        def hear(endpoint: str, body: bytes, until: float) -> Any:
            asked.append(json.loads(body)["request"])
            self.crossed = body
            answer = post(endpoint, body, until)
            between(len(asked))
            return answer

        with patch.object(published_reading, "_post", hear):
            return self.read(), asked

    def test_a_source_where_another_published_too_is_withheld(self) -> None:
        self.publish()
        self.reader_publishes()
        self.assertEqual(self.read()["state"], "read")
        # The reader holds now what the author published there, and does not say it.
        own = self.sides[self.READER].read(self.newcomer.ref, str(uuid.uuid4()))
        self.assertEqual(own["sources"], [])
        self.assertEqual(own["withheld"][0]["reason"], "holds_what_another_published")

    def test_who_is_removed_before_the_first_byte_gets_the_denial(self) -> None:
        self.publish()
        sign, asked = published_reading._sign, self.asked_for()
        directory = self.directories[self.AUTHOR]

        def removed(*args: Any) -> Any:
            signed = sign(*args)
            directory.membership.adopt(
                self.removal(self.newcomer, self.records[self.READER])
            )
            return signed

        with patch.object(published_reading, "_sign", removed):
            self.assertEqual(self.answered(asked), DENIED)

    def test_what_came_only_in_a_cut_reading_has_no_date(self) -> None:
        _, payload = self.publish()
        self.read()
        claim = self.journey.publisher_registry._event(
            payload["publisher_claim_event_id"]
        )
        event, other = self.journey.publish(
            claim,
            classification="tribe-shared",
            source_uri="hmk://dm081-synthetic/chapters/2",
        )
        self.cursor()
        self.now += 1000
        with patch.object(
            self.journey.receiver_registry,
            "close_reading",
            side_effect=SourceError("cut"),
        ):
            self.read()
        self.now += 1000
        self.withdraw(event, other)
        [source] = self.read()["sources"]
        [row] = source["not_offered"]
        self.assertEqual(
            (row["publication_id"], row["last_offered_at_ms"]),
            (other["publication_id"], None),
        )

    def test_one_reading_at_a_time(self) -> None:
        self.publish()
        side = self.sides[self.READER]
        where, inside = side._where, []

        def again(member: str) -> Any:
            if not inside:
                inside.append(None)
                inside.append(self.read())
            return where(member)

        with patch.object(side, "_where", again):
            self.assertEqual(self.read()["state"], "read")
        self.assertEqual(inside[1]["reason"], "already_reading")

    def test_nothing_of_the_reader_goes_to_who_was_removed_meanwhile(self) -> None:
        self.publish()
        self.reader_publishes()

        def remove(count: int) -> None:
            self.directories[self.READER].membership.adopt(
                self.removal(self.member, self.records[self.AUTHOR])
            )

        found, asked = self.heard(remove)
        self.assertEqual(found["sources"][0]["reason"], "not_a_member")
        self.assertEqual(len(asked), 1)

    def test_each_page_looks_again_at_whom_it_asks(self) -> None:
        _, payload = self.publish()
        claim = self.journey.publisher_registry._event(
            payload["publisher_claim_event_id"]
        )
        self.journey.publish(
            claim,
            classification="tribe-shared",
            source_uri="hmk://dm081-synthetic/chapters/2",
        )
        self.cursor()

        def remove(count: int) -> None:
            if count == 2:
                self.directories[self.READER].membership.adopt(
                    self.removal(self.member, self.records[self.AUTHOR])
                )

        with patch.object(published_reading, "ITEMS", 1):
            found, asked = self.heard(remove)
        self.assertEqual(found["sources"][0]["reason"], "not_a_member")
        self.assertEqual(len(asked), 2)

    def test_of_the_reader_goes_out_who_it_is_and_the_source_it_asks(self) -> None:
        self.publish()
        registry = self.directories[self.READER].membership
        registry.pin([self.other_policy])
        registry.adopt(self.admit(self.newcomer, self.READER, tribe=OTHER_TRIBE))
        self.reader_publishes()
        self.read()
        mine = self.journey.receiver_registry._events()
        found, asked = self.heard()
        self.assertEqual(found["state"], "read")
        sent = self.crossed.decode()
        for each in asked:
            self.assertEqual(each.keys(), self.request()["request"].keys())
            self.assertIsNone(each["continuation"])
        self.assertEqual(asked[-1]["selector"], self.journey.selector)
        for event in mine:
            told = [event["event_id"], event["content_hash"]]
            told.append(event["payload"].get("publication_id", event["event_id"]))
            for each in told:
                self.assertNotIn(each, sent)

    def test_what_is_not_for_the_tribe_is_not_offered_nor_named(self) -> None:
        self.publish("public")
        found = self.read()
        self.assertEqual((found["state"], found["sources"]), ("read", []))

    def test_a_source_that_holds_more_is_withheld_whole(self) -> None:
        # Its cursor would name also what the author published for somebody else.
        self.publish("public")
        journey, uri = self.journey, "hmk://dm081-synthetic/chapters/2"
        claim = next(
            event
            for event in journey.publisher_registry._events()
            if event["payload"].get("action") == "assert"
        )
        journey.publish(claim, classification="tribe-shared", source_uri=uri)
        self.cursor()
        own = self.sides[self.AUTHOR].read(self.member.ref, str(uuid.uuid4()))
        self.assertEqual(own["sources"], [])
        self.assertEqual(
            own["withheld"],
            [
                {
                    "source_id": journey.selector["source_id"],
                    "reason": "holds_another_classification",
                }
            ],
        )
        self.assertEqual(self.read()["sources"], [])

    # --- a request is not a message, and a message is not a request

    def test_neither_envelope_serves_as_the_other(self) -> None:
        self.publish()
        payload = text_payload("hola")
        wire = seal(
            signer=self.newcomer.signer(),
            sender=self.READER,
            recipient=self.AUTHOR,
            author={
                "being_ref": self.newcomer.ref,
                "embodiment_id": self.newcomer.bodies[0],
            },
            payload=payload,
            scope="tribe",
            tribe_ref=OUR_TRIBE,
        )
        status, _ = self.answered(
            {"request": wire["envelope"], "signature": wire["signature"]}
        )
        self.assertEqual(status, 400)
        request = self.request()
        with self.assertRaises(MailboxError):
            self.mailboxes[self.AUTHOR].intake(
                {"envelope": request["request"], "signature": request["signature"]},
                payload,
            )
        for raw in (b"", b"[]", b"{", b"[" * 100_000):
            self.assertEqual(self.sides[self.AUTHOR].answer(raw)[0], 400)

    def test_messages_arrive_while_readings_are_at_their_limit(self) -> None:
        self.publish()
        side = self.sides[self.AUTHOR]
        inside, go = threading.Semaphore(0), threading.Event()
        page = side._page

        def slow(body: Any) -> Any:
            inside.release()
            go.wait(20)
            return page(body)

        self.addCleanup(go.set)
        with patch.object(side, "_page", slow):
            readers = [
                threading.Thread(target=self.answered, args=(self.request(),))
                for _ in range(published_reading.READINGS)
            ]
            for reader in readers:
                reader.start()
            for _ in readers:
                self.assertTrue(inside.acquire(timeout=10))
            self.assertEqual(self.read()["reason"], "busy")
            payload = text_payload("hola")
            wire = seal(
                signer=self.newcomer.signer(),
                sender=self.READER,
                recipient=self.AUTHOR,
                author={
                    "being_ref": self.newcomer.ref,
                    "embodiment_id": self.newcomer.bodies[0],
                },
                payload=payload,
                scope="tribe",
                tribe_ref=OUR_TRIBE,
            )
            receipt = self.mailboxes[self.AUTHOR].intake(wire, payload)
            self.assertIsNotNone(receipt)
            go.set()
            for reader in readers:
                reader.join(10)
        self.assertEqual(self.read()["state"], "read")

    # --- when nothing comes, it is told once and by its name

    def elsewhere(self, answer: Any) -> None:
        """The author's address is served by something that answers this."""
        asked = self.asked = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(handler) -> None:
                length = int(handler.headers["Content-Length"])
                asked.append(json.loads(handler.rfile.read(length))["request"])
                assert handler.path == PUBLISHED_PATH
                answer(handler)

            def log_message(handler, *_: Any) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_address[1]}{INTAKE_PATH}"
        self.directories[self.READER].route = lambda _: url

    def test_an_answer_cut_or_too_large_or_not_its_author_s_is_named(self) -> None:
        self.publish()

        def send(raw: bytes, length: int | None = None, status: int = 200) -> Any:
            def answer(handler: Any) -> None:
                handler.send_response(status)
                handler.send_header("Content-Length", str(length or len(raw)))
                handler.end_headers()
                handler.wfile.write(raw)

            return answer

        genuine = self.answered(self.request())[1]
        big = b" " * (published_reading.ANSWER_BYTES + 1)
        cases = {
            "not_there_yet": send(b"{}", status=404),
            "answer_cut_short": send(b'{"a', length=900),
            "answer_too_large": send(big),
            "invalid_answer": send(canonical_bytes(genuine)),
        }
        for reason, answer in cases.items():
            with self.subTest(reason):
                self.elsewhere(answer)
                found = self.read()
                self.assertEqual(
                    (found["state"], found["reason"], found["sources"]),
                    ("not_read", reason, []),
                )
                self.assertEqual(len(self.asked), 1)

    def test_an_author_that_never_ends_costs_a_bounded_time(self) -> None:
        def drip(handler: Any) -> None:
            handler.send_response(200)
            handler.end_headers()
            with contextlib.suppress(OSError):
                for _ in range(100):
                    handler.wfile.write(b" ")
                    handler.wfile.flush()
                    time.sleep(0.05)

        self.elsewhere(drip)
        with patch.object(published_reading, "READ_SECONDS", 0.5):
            began = time.monotonic()
            self.assertEqual(self.read()["reason"], "more_another_day")
            self.assertLess(time.monotonic() - began, 3)

    def test_who_is_not_a_member_or_has_no_host_is_not_asked(self) -> None:
        self.assertEqual(self.read(Being("dave", ("omega",)))["reason"], "not_a_member")
        self.directories[self.READER].route = lambda _: None
        self.assertEqual(self.read()["reason"], "no_route")


if __name__ == "__main__":
    unittest.main()
