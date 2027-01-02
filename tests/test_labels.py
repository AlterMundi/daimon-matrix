"""Embodiment labels are derived presentation, never authority."""

from __future__ import annotations

import unittest
from dataclasses import replace

from daimon_matrix.labels import (
    LABEL_SCHEMA,
    MAX_LABEL_BYTES,
    LabelError,
    LabelIndex,
    body_ref_parts,
    derive_labels,
    discriminator,
    parse_selector,
    validate_registry,
)

BEING = "dm:being:v1:" + "A" * 43
OTHER = "dm:being:v1:" + "B" * 43
HERMES_BODY = "embodiment:195a923d-5896-4cce-83e6-4defcfa011f3"
CODEX_BODY = "embodiment:7469563e-8b5b-4a5a-a55f-840318518c9e"
REMOTE_BODY = "embodiment:f37a3f1a-a745-41e3-8d33-f84f230e616c"
SIBLING_BODY = "embodiment:00000000-1111-2222-3333-444444444444"


def registry(**overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "schema": LABEL_SCHEMA,
        "beings": {BEING: "compaii", OTHER: "oliva"},
        "overrides": {
            HERMES_BODY: {"harness": "hermes"},
        },
    }
    value.update(overrides)
    return value


def entries() -> list[dict[str, str]]:
    return [
        {
            "being_ref": BEING,
            "embodiment_id": HERMES_BODY,
            "body_ref": "cli:legion:compaii-chat",
        },
        {
            "being_ref": BEING,
            "embodiment_id": CODEX_BODY,
            "body_ref": "codex:legion:compaii",
        },
        {
            "being_ref": BEING,
            "embodiment_id": REMOTE_BODY,
            "body_ref": "cluster:daimonmatrix:compaii",
        },
    ]


class TestRegistry(unittest.TestCase):
    def test_valid_registry_is_closed_and_normalized(self) -> None:
        result = validate_registry(registry())
        self.assertEqual(result["beings"][BEING], "compaii")
        self.assertEqual(result["overrides"][HERMES_BODY], {"harness": "hermes"})

    def test_rejects_wrong_schema_extra_keys_and_bad_names(self) -> None:
        for bad in (
            {**registry(), "schema": "dm.labels.registry/v2"},
            {**registry(), "extra": {}},
            {**registry(), "beings": {BEING: "CompAII"}},
            {**registry(), "beings": {"not-a-being-ref": "compaii"}},
            {**registry(), "overrides": {HERMES_BODY: {}}},
            {**registry(), "overrides": {HERMES_BODY: {"model": "qwen"}}},
            {**registry(), "overrides": {"plain": {"host": "legion"}}},
            "not-a-mapping",
        ):
            with self.subTest(bad=str(bad)[:60]), self.assertRaises(LabelError):
                validate_registry(bad)

    def test_rejects_one_name_for_two_beings(self) -> None:
        with self.assertRaises(LabelError) as caught:
            validate_registry(registry(beings={BEING: "compaii", OTHER: "compaii"}))
        self.assertEqual(str(caught.exception), "labels_being_name_duplicated")


class TestDisplayNames(unittest.TestCase):
    def index(self, **names: str) -> LabelIndex:
        return LabelIndex(
            entries(), registry(display_names={BEING: names["being"]} if names else {})
        )

    def test_a_renamed_being_is_read_by_its_name_and_reached_by_its_label(self) -> None:
        from daimon_matrix.messaging import _display_identity, _sender_display

        index = self.index(being="L")
        origin = {"embodiment_id": CODEX_BODY}
        self.assertEqual(_display_identity(BEING, index), "L")
        self.assertEqual(_sender_display(index, origin, BEING), "L · codex@legion")
        self.assertEqual(_display_identity(OTHER, index), "oliva")
        # The signed coordinates and the routing label are what they were.
        self.assertEqual(index.label_of(CODEX_BODY), "compaii.codex@legion")
        self.assertEqual(len(index.resolve("compaii")), 3)
        self.assertEqual(index.being_name_of_ref(BEING), "compaii")
        for shown in ("L", "l", "L · codex@legion", "l.codex@legion"):
            with self.subTest(shown=shown), self.assertRaises(LabelError):
                index.resolve(shown)

    def test_without_a_display_name_everything_reads_as_before(self) -> None:
        for index in (LabelIndex(entries(), registry()), self.index()):
            self.assertEqual(index.display_name_of_ref(BEING), "compaii")
            self.assertEqual(
                index.display_label(index.targets[CODEX_BODY]), "compaii.codex@legion"
            )
            self.assertIsNone(index.display_name_of_ref("dm:being:v1:" + "C" * 43))

    def test_names_in_any_script_are_accepted(self) -> None:
        for name in (
            "L",
            "R-2",
            "Ana María",
            "Ñandú",
            "O'Hara",
            "美咲",
            "सीता",
            "กิตติ",
            "luz",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    self.index(being=name).display_name_of_ref(BEING), name
                )

    def test_a_name_cannot_pose_as_another_being_or_as_a_label(self) -> None:
        for name in (
            "Oliva",
            "compaii.codex",
            "oliva",
            "a@b",
            "a/b",
            "a\nb",
            " L",
            "L ",
            "a  b",
            "",
            "x" * 41,
            "A\u200bB",
            "A\u202eB",
            "An\u0303a",
            "L\n",
            "x" * 40 + "\n",
            "oliva\n",
            "\uff4fliva",
            "compaii",
            "\u0e34",
            "L \u0e34",
            "\u3164",
            "L\u3164",
            "L\ufe0f",
            "L\u034f",
            "L\u200d",
        ):
            with self.subTest(name=repr(name)), self.assertRaises(LabelError):
                self.index(being=name)
        with self.assertRaises(LabelError) as caught:
            validate_registry(registry(display_names={BEING: "Luz", OTHER: "luz"}))
        self.assertEqual(str(caught.exception), "labels_display_name_duplicated")
        with self.assertRaises(LabelError):
            validate_registry(registry(display_names={"dm:being:v1:" + "C" * 43: "L"}))

    def test_two_names_stay_two_names_up_to_the_echo(self) -> None:
        from daimon_matrix.mailbox import _echo_name
        from daimon_matrix.messaging import _sender_display
        from daimon_matrix.telegram_mirror import _readable_identity

        def read(mine: str, other: str) -> list[str]:
            index = LabelIndex(
                entries(), registry(display_names={BEING: mine, OTHER: other})
            )
            name_of = _echo_name(index)
            self.assertEqual([name_of(BEING), name_of(OTHER)], [mine, other])
            target = index.targets[CODEX_BODY]
            other_body = replace(target, being_ref=OTHER, label="oliva.codex@legion")
            origin = {"embodiment_id": CODEX_BODY}
            return [
                _readable_identity(_sender_display(index, origin, BEING)),
                _readable_identity(index.display_label(other_body)),
            ]

        for mine, other in (("\u0131ra", "ira"), ("luz", "Sol")):
            with self.subTest(mine=mine):
                shown = read(mine, other)
                self.assertTrue(shown[0].startswith(mine + " · "), shown)
                self.assertTrue(shown[1].startswith(other + " · "), shown)
        # Without a chosen name the echo writes the initial as it always did.
        self.assertEqual(_echo_name(LabelIndex(entries(), registry()))(OTHER), "Oliva")


class TestDerivation(unittest.TestCase):
    def test_derives_from_signed_body_facts_and_overrides(self) -> None:
        derived = derive_labels(entries(), registry())
        self.assertEqual(derived[HERMES_BODY].label, "compaii.hermes@legion")
        self.assertEqual(derived[CODEX_BODY].label, "compaii.codex@legion")
        self.assertEqual(derived[REMOTE_BODY].label, "compaii.cluster@daimonmatrix")
        self.assertEqual(derived[REMOTE_BODY].being_ref, BEING)

    def test_body_ref_shape_is_exact(self) -> None:
        self.assertEqual(
            body_ref_parts("codex:legion:compaii"), ("codex", "legion", "compaii")
        )
        for bad in ("legion:compaii", "codex::compaii", "", "a:b:c:d", "A:b:c"):
            with self.subTest(bad=bad), self.assertRaises(LabelError):
                body_ref_parts(bad)

    def test_missing_being_name_fails_closed(self) -> None:
        with self.assertRaises(LabelError) as caught:
            derive_labels(entries(), registry(beings={OTHER: "oliva"}))
        self.assertEqual(str(caught.exception), "labels_being_name_missing")

    def test_duplicated_and_malformed_entries_fail_closed(self) -> None:
        rows = entries()
        with self.assertRaises(LabelError):
            derive_labels([*rows, rows[0]], registry())
        with self.assertRaises(LabelError):
            derive_labels([{**rows[0], "body_ref": "nope"}], registry())

    def test_collision_gets_deterministic_discriminator(self) -> None:
        rows = [
            *entries(),
            {
                "being_ref": BEING,
                "embodiment_id": SIBLING_BODY,
                "body_ref": "codex:legion:compaii-second",
            },
        ]
        derived = derive_labels(rows, registry())
        expected = f"compaii.codex@legion-{discriminator(CODEX_BODY)}"
        labels = {derived[CODEX_BODY].label, derived[SIBLING_BODY].label}
        self.assertEqual(len(labels), 2)
        self.assertIn(expected, labels)
        self.assertTrue(all(len(item.encode()) <= MAX_LABEL_BYTES for item in labels))

    def test_explicit_discriminator_wins_and_stays_unique(self) -> None:
        rows = [
            entries()[1],
            {
                "being_ref": BEING,
                "embodiment_id": SIBLING_BODY,
                "body_ref": "codex:legion:compaii-second",
            },
        ]
        local = registry(
            overrides={
                CODEX_BODY: {"discriminator": "work"},
                SIBLING_BODY: {"discriminator": "home"},
            }
        )
        derived = derive_labels(rows, local)
        self.assertEqual(derived[CODEX_BODY].label, "compaii.codex@legion-work")
        self.assertEqual(derived[SIBLING_BODY].label, "compaii.codex@legion-home")


class TestResolution(unittest.TestCase):
    def test_native_we_projection_resolves_signed_body_and_credential(self) -> None:
        from daimon_matrix.runtime import VisibilityFactoryContext
        from daimon_matrix.weave import RootAuthority
        from tests.test_dm022_ledger import RootLedgerFixture

        fixture = RootLedgerFixture()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        authority = RootAuthority(
            fixture.manifest, fixture.state, fixture.credentials, fixture.incarnations
        )
        being_ref = authority.manifest.being_ref
        rows = [
            dict(
                being_ref=being_ref,
                embodiment_id=row["embodiment_id"],
                body_ref=row["body_ref"],
            )
            for row in authority.manifest.value["embodiments"]
            if row["status"] == "active"
        ]
        index = LabelIndex(
            rows, dict(schema=LABEL_SCHEMA, beings={being_ref: "compaii"}, overrides={})
        )
        context = VisibilityFactoryContext(
            authority=authority,
            origin=fixture.origins["legion"],
            runtime_id="synthetic-resolver",
            runtime_label="synthetic-resolver",
            signer_public_key=b"x" * 32,
            bundle_sha256="a" * 64,
            authorities={being_ref: authority},
            labels=index,
        )
        # Coordinates emitted by the actual /we projection producer, after
        # its existing carrier/credential verification. Two bodies, one being.
        origin = fixture.origins["legion"]
        recipient = fixture.origins["daimonmatrix"]
        sender = being_ref + "/" + origin["embodiment_id"]
        credential_id = next(
            key
            for key, value in authority.credentials.items()
            if value["body"]["embodiment_id"] == recipient["embodiment_id"]
        )
        self.assertEqual(context.display_identity(sender), "compaii.cluster@legion")
        self.assertEqual(
            context.display_identity(credential_id), "compaii.cluster@daimonmatrix"
        )
        self.assertNotEqual(
            context.display_identity(sender), context.display_identity(credential_id)
        )
        false_sender = OTHER + "/" + origin["embodiment_id"]
        self.assertEqual(context.display_identity(false_sender), false_sender)
        self.assertEqual(
            context.display_identity("dm:identity:v1:unknown"), "dm:identity:v1:unknown"
        )
        self.assertEqual(context.display_identity(being_ref), "compaii")

    def setUp(self) -> None:
        self.index = LabelIndex(entries(), registry())

    def test_verified_peer_facts_resolve_body_without_inventing_an_unknown_name(
        self,
    ) -> None:
        peer = {
            "being_ref": OTHER,
            "embodiment_id": "embodiment:synthetic:oliva",
            "body_ref": "codex:daimonmatrix:oliva",
        }
        extended = self.index._with_verified_entries([peer])
        self.assertEqual(
            extended.label_of(peer["embodiment_id"]), "oliva.codex@daimonmatrix"
        )
        unknown = {
            **peer,
            "being_ref": "dm:being:v1:" + "C" * 43,
            "embodiment_id": SIBLING_BODY,
        }
        self.assertNotIn(
            SIBLING_BODY, extended._with_verified_entries([unknown]).targets
        )

    def test_conflicting_cross_being_body_id_has_no_false_label(self) -> None:
        from daimon_matrix.messaging import _sender_display

        conflicting = {
            "being_ref": OTHER,
            "embodiment_id": CODEX_BODY,
            "body_ref": "codex:daimonmatrix:oliva",
        }
        # Even before registry extension, the other being cannot borrow our label.
        self.assertEqual(_sender_display(self.index, conflicting, OTHER), "oliva")
        extended = self.index._with_verified_entries([conflicting])
        self.assertNotIn(CODEX_BODY, extended.targets)
        display = _sender_display(extended, conflicting, OTHER, body_fallback=True)
        self.assertIn("oliva · cuerpo", display)
        self.assertIn(CODEX_BODY.removeprefix("embodiment:"), display)

    def test_one_label_resolves_one_body(self) -> None:
        (target,) = self.index.resolve("compaii.codex@legion")
        self.assertEqual(target.embodiment_id, CODEX_BODY)
        self.assertEqual(target.being_ref, BEING)

    def test_being_level_selector_resolves_every_embodiment(self) -> None:
        targets = self.index.resolve("compaii")
        self.assertEqual(len(targets), 3)
        self.assertEqual(
            [item.label for item in targets],
            sorted(item.label for item in targets),
        )
        self.assertFalse(parse_selector("compaii.codex@legion").being_level)
        self.assertTrue(parse_selector("compaii").being_level)

    def test_unknown_ambiguous_and_invalid_selectors_fail_closed(self) -> None:
        for bad in (
            "compaii.goose@legion",
            "nobody",
            "compaii.codex",
            "@legion",
            "compaii..codex@legion",
            "compaii codex@legion",
            "",
            None,
            "x" * 200,
        ):
            with self.subTest(bad=str(bad)[:40]), self.assertRaises(LabelError):
                self.index.resolve(bad)

    def test_label_of_unknown_body_fails_closed(self) -> None:
        with self.assertRaises(LabelError):
            self.index.label_of(SIBLING_BODY)

    def test_relabeling_never_changes_identity_refs(self) -> None:
        before = derive_labels(entries(), registry())[CODEX_BODY]
        after = derive_labels(
            entries(), registry(overrides={CODEX_BODY: {"harness": "goose"}})
        )[CODEX_BODY]
        self.assertEqual(before.label, "compaii.codex@legion")
        self.assertEqual(after.label, "compaii.goose@legion")
        self.assertEqual(before.being_ref, after.being_ref)
        self.assertEqual(before.embodiment_id, after.embodiment_id)

    def test_index_exposes_no_signing_or_verification_surface(self) -> None:
        public = {name for name in dir(self.index) if not name.startswith("_")}
        self.assertEqual(
            public,
            {
                "being_name_of_ref",
                "being_ref_of_name",
                "chosen_name_of_ref",
                "display_label",
                "display_name_of_ref",
                "label_of",
                "resolve",
                "targets",
            },
        )


if __name__ == "__main__":
    unittest.main()
