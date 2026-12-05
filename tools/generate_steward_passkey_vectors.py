#!/usr/bin/env python3
"""Generate deterministic steward passkey vectors (specs/tribe-membership.md §3.1).

A software authenticator with fixed keys signs one batch; each vector holds the
pinned key, one document and its steward signature, and the expected outcome
(`valid` or the stable refusal code). ES256 uses deterministic ECDSA
(RFC 6979) and EdDSA is deterministic, so `--check` compares bytes.
`browser-virtual-authenticator.json` is captured from a real browser and is
not generated here.
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any, Final

ROOT: Final = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from daimon_matrix.canonical import b64url, unb64url  # noqa: E402
from daimon_matrix.steward_passkey import (  # noqa: E402
    EDDSA,
    ES256,
    StewardKey,
    batch_challenge,
    key_from_registration,
    signing_request,
    steward_entries,
)
from daimon_matrix.tribe_membership import admission_body, policy_body  # noqa: E402
from tests.passkey_fixtures import ORIGIN, RP_ID, SoftwareAuthenticator  # noqa: E402

VECTOR_ROOT: Final = ROOT / "vectors/steward-passkey/v1"
NOW: Final = 1_780_000_000_000
TRIBE: Final = "dm:tribe:v1:vector-tribe"
MEMBER: Final = "dm:being:v1:" + "B" * 43
CO_SIGNER: Final = "dm:being:v1:" + "C" * 43


def _documents(kid: str) -> list[tuple[str, dict[str, Any]]]:
    bodies = [
        policy_body(
            tribe_ref=TRIBE,
            steward_kid=kid,
            co_signer_being_ref=CO_SIGNER,
            issued_at_ms=NOW,
        ),
        admission_body(
            tribe_ref=TRIBE,
            admission_id="00000000-0000-4000-8000-000000000001",
            being_ref=MEMBER,
            authority_manifest_hash="ab" * 32,
            home="member@host-b",
            endpoint=None,
            issued_at_ms=NOW,
        ),
    ]
    return [(body["schema"], body) for body in bodies]


def _vectors() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for alg, label in ((ES256, "es256"), (EDDSA, "eddsa")):
        _vectors_for(alg, label, out)
    return out


def _vectors_for(alg: int, label: str, out: dict[str, dict[str, Any]]) -> None:
    authenticator = SoftwareAuthenticator(b"vector-steward-" + label.encode(), alg=alg)
    descriptor = key_from_registration(
        authenticator.register(), rp_id=RP_ID, origins=[ORIGIN]
    )
    key = StewardKey.parse(descriptor)
    documents = _documents(key.kid)
    request = signing_request(key, documents, issued_at_ms=NOW)
    entries = steward_entries(key, request, authenticator.sign_request(request))
    challenge = batch_challenge(request["batch"])

    def vector(
        name: str,
        expected: str,
        note: str,
        index: int = 1,
        entry: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        *,
        _key: StewardKey = key,
        _descriptor: dict[str, Any] = descriptor,
        _documents: list[tuple[str, dict[str, Any]]] = documents,
        _entries: list[dict[str, Any]] = entries,
    ) -> None:
        schema, original = _documents[index]
        out[f"{label}-{name}.json"] = {
            "schema": "dm.tribe.steward-passkey-vector/v1",
            "note": note,
            "steward_key": _descriptor,
            "steward_kid": _key.kid,
            "schema_signed": schema,
            "body": body if body is not None else original,
            "steward": entry if entry is not None else _entries[index],
            "expected": expected,
        }

    def reassert(**options: Any) -> dict[str, Any]:
        entry = copy.deepcopy(entries[1])
        entry["webauthn"].update(
            authenticator.assert_challenge(
                options.pop("challenge", challenge), **options
            )
        )
        return entry

    vector("policy", "valid", "The policy, first document of the batch.", index=0)
    vector("admission", "valid", "An admission signed by the same assertion.")
    vector(
        "counter",
        "valid",
        "A non-zero signature counter is accepted and never compared.",
        entry=reassert(counter=41),
    )
    vector(
        "body-changed",
        "passkey_document_not_in_batch",
        "The admission body differs from the digest the batch lists.",
        body=dict(documents[1][1], home="mallory@host-m"),
    )
    vector(
        "origin",
        "passkey_origin_refused",
        "clientDataJSON names an origin the key does not allow.",
        entry=reassert(origin="https://evil.example"),
    )
    vector(
        "cross-origin",
        "passkey_origin_refused",
        "The ceremony ran in a cross-origin frame.",
        entry=reassert(crossOrigin=True),
    )
    vector(
        "type",
        "passkey_ceremony_type",
        "A webauthn.create ceremony, not webauthn.get.",
        entry=reassert(kind="webauthn.create"),
    )
    vector(
        "rp",
        "passkey_rp_mismatch",
        "authenticatorData hashes another relying party id.",
        entry=reassert(rp_id="evil.example"),
    )
    vector(
        "no-uv",
        "passkey_user_not_verified",
        "User presence without user verification (no biometric or PIN).",
        entry=reassert(flags=0x01),
    )
    vector(
        "no-up",
        "passkey_user_not_present",
        "User verification flag without user presence.",
        entry=reassert(flags=0x04),
    )
    vector(
        "challenge",
        "passkey_challenge_mismatch",
        "The assertion answers another challenge than this batch.",
        entry=reassert(challenge=b"\x01" * 32),
    )
    tampered = copy.deepcopy(entries[1])
    raw = unb64url(tampered["webauthn"]["signature"])
    tampered["webauthn"]["signature"] = b64url(raw[:-1] + bytes([raw[-1] ^ 1]))
    vector(
        "signature",
        "passkey_signature_invalid",
        "One bit of the signature changed.",
        entry=tampered,
    )


def _render(value: Any) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args()
    vectors = _vectors()
    files = {name: _render(value) for name, value in vectors.items()}
    files["index.json"] = _render(
        {
            "schema": "dm.tribe.steward-passkey-vectors/v1",
            "specification": "specs/tribe-membership.md#31-passkey-steward",
            "vectors": [
                {"file": name, "expected": vectors[name]["expected"]}
                for name in sorted(vectors)
            ],
        }
    )
    stale = [
        name
        for name, raw in files.items()
        if not (VECTOR_ROOT / name).is_file()
        or (VECTOR_ROOT / name).read_bytes() != raw
    ]
    if arguments.check:
        if stale:
            print(f"steward passkey vectors stale: {', '.join(sorted(stale))}")
            return 1
        print(f"steward passkey vectors current ({len(files)} files)")
        return 0
    VECTOR_ROOT.mkdir(parents=True, exist_ok=True)
    for name, raw in files.items():
        (VECTOR_ROOT / name).write_bytes(raw)
    print(f"wrote {len(files)} files to {VECTOR_ROOT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
