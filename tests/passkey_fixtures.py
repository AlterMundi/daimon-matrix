"""A software WebAuthn authenticator for steward passkey tests and vectors.

It produces the same bytes a browser and platform authenticator return:
`clientDataJSON`, `attestationObject` (format `none`), authenticator data and
ES256 (DER) or EdDSA signatures. It imports only `src` and cryptography.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from daimon_matrix.canonical import b64url
from daimon_matrix.steward_passkey import (
    ASSERTION_SCHEMA,
    EDDSA,
    ES256,
    REGISTRATION_SCHEMA,
)

RP_ID = "steward.example.test"
ORIGIN = "https://steward.example.test"


def cbor(value: Any) -> bytes:
    """Canonical CBOR for the small values WebAuthn uses."""

    def head(major: int, argument: int) -> bytes:
        if argument < 24:
            return bytes([major << 5 | argument])
        for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if argument < 1 << (8 * size):
                return bytes([major << 5 | info]) + argument.to_bytes(size, "big")
        raise ValueError("too large")

    if isinstance(value, bool):
        return bytes([0xF5 if value else 0xF4])
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return head(3, len(raw)) + raw
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(item) for item in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(
            cbor(key) + cbor(item) for key, item in value.items()
        )
    raise TypeError(type(value).__name__)


class SoftwareAuthenticator:
    """One passkey: a private key, a credential id and a relying party."""

    def __init__(
        self,
        seed: bytes,
        *,
        alg: int = ES256,
        rp_id: str = RP_ID,
        origin: str = ORIGIN,
    ) -> None:
        digest = hashlib.sha256(b"software-authenticator\x00" + seed).digest()
        self.alg = alg
        self.rp_id = rp_id
        self.origin = origin
        self.credential_id = hashlib.sha256(b"credential\x00" + seed).digest()[:20]
        if alg == ES256:
            scalar = int.from_bytes(digest, "big") % (
                0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551 - 1
            )
            self.key: Any = ec.derive_private_key(scalar + 1, ec.SECP256R1())
        elif alg == EDDSA:
            self.key = Ed25519PrivateKey.from_private_bytes(digest)
        else:
            raise ValueError("alg")

    def cose_key(self) -> bytes:
        if self.alg == ES256:
            numbers = self.key.public_key().public_numbers()
            return cbor(
                {
                    1: 2,
                    3: ES256,
                    -1: 1,
                    -2: numbers.x.to_bytes(32, "big"),
                    -3: numbers.y.to_bytes(32, "big"),
                }
            )
        from cryptography.hazmat.primitives import serialization

        raw = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return cbor({1: 1, 3: EDDSA, -1: 6, -2: raw})

    def authenticator_data(
        self,
        *,
        flags: int,
        counter: int = 0,
        attested: bool = False,
        rp_id: str | None = None,
    ) -> bytes:
        data = (
            hashlib.sha256((rp_id or self.rp_id).encode("ascii")).digest()
            + bytes([flags | (0x40 if attested else 0)])
            + counter.to_bytes(4, "big")
        )
        if attested:
            data += (
                bytes(16)
                + len(self.credential_id).to_bytes(2, "big")
                + self.credential_id
                + self.cose_key()
            )
        return data

    @staticmethod
    def client_data(kind: str, challenge: bytes, origin: str, **extra: Any) -> bytes:
        value = {"type": kind, "challenge": b64url(challenge), "origin": origin}
        value.update(extra)
        return json.dumps(value, separators=(",", ":")).encode("utf-8")

    def sign(self, message: bytes) -> bytes:
        if self.alg == ES256:
            return self.key.sign(
                message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)
            )
        return self.key.sign(message)

    def register(
        self,
        challenge: bytes = b"\x00" * 32,
        *,
        flags: int = 0x05,
        origin: str | None = None,
    ) -> dict[str, Any]:
        """What the signing page returns after navigator.credentials.create."""
        client = self.client_data("webauthn.create", challenge, origin or self.origin)
        attestation = cbor(
            {
                "fmt": "none",
                "attStmt": {},
                "authData": self.authenticator_data(flags=flags, attested=True),
            }
        )
        return {
            "schema": REGISTRATION_SCHEMA,
            "rp_id": self.rp_id,
            "origin": origin or self.origin,
            "credential_id": b64url(self.credential_id),
            "client_data_json": b64url(client),
            "attestation_object": b64url(attestation),
        }

    def assert_challenge(
        self,
        challenge: bytes,
        *,
        flags: int = 0x05,
        counter: int = 0,
        kind: str = "webauthn.get",
        origin: str | None = None,
        rp_id: str | None = None,
        **extra: Any,
    ) -> dict[str, str]:
        """The raw parts of one navigator.credentials.get assertion."""
        client = self.client_data(kind, challenge, origin or self.origin, **extra)
        auth = self.authenticator_data(flags=flags, counter=counter, rp_id=rp_id)
        signature = self.sign(auth + hashlib.sha256(client).digest())
        return {
            "credential_id": b64url(self.credential_id),
            "authenticator_data": b64url(auth),
            "client_data_json": b64url(client),
            "signature": b64url(signature),
        }

    def sign_request(self, request: dict[str, Any], **options: Any) -> dict[str, str]:
        """What the signing page returns for a prepared request."""
        challenge = bytes.fromhex(request["batch_sha256"])
        return {
            "schema": ASSERTION_SCHEMA,
            "batch_sha256": request["batch_sha256"],
            **self.assert_challenge(challenge, **options),
        }
