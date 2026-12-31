"""Passkey (WebAuthn) steward key and signatures for tribe membership.

Normative contract: `specs/tribe-membership.md` §3.1. The steward may hold a
passkey instead of a raw Ed25519 key. Its public key is the COSE key from the
registration, pinned together with the relying party id and the allowed origins
in a `dm.tribe.steward-key/v1` descriptor; the steward key id commits to all
of it.

A passkey signs a WebAuthn assertion. Its challenge is the digest of a signed
batch (`dm.tribe.steward-batch/v1`) listing the digest of every document the
steward approves with one touch, so several records share one assertion. A
verifier needs no network and no authenticator metadata: it checks the relying
party, the origin, the ceremony type, the challenge, user presence and
verification, the credential and the signature over
`authenticatorData || SHA-256(clientDataJSON)`. The signature counter is not
required to increase (synced passkeys report zero).

Nothing here holds a private key or starts any attention.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from daimon_core.canonical import b64url, canonical_bytes, domain_bytes, unb64url

KEY_SCHEMA = "dm.tribe.steward-key/v1"
BATCH_SCHEMA = "dm.tribe.steward-batch/v1"
REGISTRATION_SCHEMA = "dm.tribe.steward-registration/v1"
ASSERTION_SCHEMA = "dm.tribe.steward-assertion/v1"
REQUEST_SCHEMA = "dm.tribe.steward-signing-request/v1"
ES256 = -7
EDDSA = -8
MAX_BATCH = 256
_RP_ID_PATTERN = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_ORIGIN_PATTERN = re.compile(r"^https://[a-z0-9.-]{1,253}(?::[0-9]{1,5})?$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_SCHEMA_NAME = re.compile(r"^dm\.[a-z0-9.-]{1,80}/v[0-9]{1,3}$")
FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_AT = 0x40
_KEY_FIELDS = {"schema", "kind", "alg", "cose_key", "credential_id", "rp_id", "origins"}
_BATCH_FIELDS = {"schema", "steward_kid", "issued_at_ms", "items"}
_WEBAUTHN_FIELDS = {
    "batch",
    "index",
    "credential_id",
    "authenticator_data",
    "client_data_json",
    "signature",
}


class PasskeyError(ValueError):
    """A refused key, batch or assertion; `code` is stable and safe to show."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# -- minimal CBOR (RFC 8949) for registration objects and COSE keys ----------


def _cbor(data: bytes, pos: int, depth: int = 0) -> tuple[Any, int]:
    if depth > 8 or pos >= len(data):
        raise PasskeyError("passkey_cbor_invalid")
    initial = data[pos]
    major, info = initial >> 5, initial & 0x1F
    pos += 1
    if info < 24:
        argument = info
    elif info in (24, 25, 26, 27):
        size = 1 << (info - 24)
        if pos + size > len(data):
            raise PasskeyError("passkey_cbor_invalid")
        argument = int.from_bytes(data[pos : pos + size], "big")
        pos += size
    else:
        # Indefinite lengths, floats and break codes never occur here.
        raise PasskeyError("passkey_cbor_invalid")
    if major == 0:
        return argument, pos
    if major == 1:
        return -1 - argument, pos
    if major in (2, 3):
        end = pos + argument
        if end > len(data):
            raise PasskeyError("passkey_cbor_invalid")
        raw = data[pos:end]
        if major == 2:
            return bytes(raw), end
        try:
            return raw.decode("utf-8"), end
        except UnicodeDecodeError as error:
            raise PasskeyError("passkey_cbor_invalid") from error
    if major == 4:
        if argument > 64:
            raise PasskeyError("passkey_cbor_invalid")
        items = []
        for _ in range(argument):
            item, pos = _cbor(data, pos, depth + 1)
            items.append(item)
        return items, pos
    if major == 5:
        if argument > 64:
            raise PasskeyError("passkey_cbor_invalid")
        mapping: dict[Any, Any] = {}
        for _ in range(argument):
            key, pos = _cbor(data, pos, depth + 1)
            if not isinstance(key, (int, str)) or key in mapping:
                raise PasskeyError("passkey_cbor_invalid")
            mapping[key], pos = _cbor(data, pos, depth + 1)
        return mapping, pos
    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], pos
    raise PasskeyError("passkey_cbor_invalid")


def cbor_decode(data: bytes, *, prefix: bool = False) -> tuple[Any, int]:
    """Decode one CBOR item; unless `prefix`, it must use every byte."""
    value, end = _cbor(bytes(data), 0)
    if not prefix and end != len(data):
        raise PasskeyError("passkey_cbor_invalid")
    return value, end


def cose_public_key(cose: bytes) -> tuple[int, Any]:
    """(alg, public key) of an ES256 (P-256) or EdDSA (Ed25519) COSE key."""
    key, _ = cbor_decode(cose)
    if not isinstance(key, dict):
        raise PasskeyError("passkey_key_invalid")
    try:
        if key.get(3) == ES256:
            x, y = key.get(-2), key.get(-3)
            if (
                set(key) != {1, 3, -1, -2, -3}
                or (key[1], key[-1]) != (2, 1)
                or not isinstance(x, bytes)
                or not isinstance(y, bytes)
                or len(x) != 32
                or len(y) != 32
            ):
                raise PasskeyError("passkey_key_invalid")
            numbers = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
            )
            return ES256, numbers.public_key()
        if key.get(3) == EDDSA:
            x = key.get(-2)
            if (
                set(key) != {1, 3, -1, -2}
                or (key[1], key[-1]) != (1, 6)
                or not isinstance(x, bytes)
                or len(x) != 32
            ):
                raise PasskeyError("passkey_key_invalid")
            return EDDSA, Ed25519PublicKey.from_public_bytes(x)
    except PasskeyError:
        raise
    except ValueError as error:
        raise PasskeyError("passkey_key_invalid") from error
    raise PasskeyError("passkey_algorithm_unsupported")


# -- the steward key -----------------------------------------------------------


def _b64(value: Any, *, maximum: int = 4096) -> bytes:
    if not isinstance(value, str) or not 0 < len(value) <= maximum:
        raise PasskeyError("passkey_encoding_invalid")
    try:
        return unb64url(value)
    except ValueError as error:
        raise PasskeyError("passkey_encoding_invalid") from error


def key_descriptor(
    *, cose_key: bytes, credential_id: bytes, rp_id: str, origins: Sequence[str]
) -> dict[str, Any]:
    """The pinned public descriptor of a passkey steward key."""
    alg, _ = cose_public_key(cose_key)
    descriptor = {
        "schema": KEY_SCHEMA,
        "kind": "webauthn",
        "alg": alg,
        "cose_key": b64url(cose_key),
        "credential_id": b64url(credential_id),
        "rp_id": rp_id,
        "origins": list(origins),
    }
    StewardKey.parse(descriptor)
    return descriptor


class StewardKey:
    """A pinned steward key: raw Ed25519 or a passkey descriptor.

    `kid` is what policies and signatures name. For Ed25519 it is the
    SHA-256 of the raw key (unchanged from the first release); for a passkey it
    is the SHA-256 of the canonical descriptor, so the relying party and origins
    are part of what the policy pins.
    """

    def __init__(
        self,
        *,
        kind: str,
        kid: str,
        public: Any,
        descriptor: dict[str, Any] | None = None,
        raw: bytes | None = None,
    ) -> None:
        self.kind = kind
        self.kid = kid
        self.public = public
        self.descriptor = descriptor
        self.raw = raw

    @classmethod
    def parse(cls, value: Any) -> StewardKey:
        if isinstance(value, StewardKey):
            return value
        if isinstance(value, str):
            try:
                value = unb64url(value, length=32)
            except ValueError as error:
                raise PasskeyError("membership_steward_invalid") from error
        if isinstance(value, bytes):
            if len(value) != 32:
                raise PasskeyError("membership_steward_invalid")
            return cls(
                kind="ed25519",
                kid="steward:" + hashlib.sha256(value).hexdigest()[:32],
                public=Ed25519PublicKey.from_public_bytes(value),
                raw=value,
            )
        if not isinstance(value, Mapping) or set(value) != _KEY_FIELDS:
            raise PasskeyError("membership_steward_invalid")
        descriptor = dict(value)
        origins = descriptor["origins"]
        if (
            descriptor["schema"] != KEY_SCHEMA
            or descriptor["kind"] != "webauthn"
            or descriptor["alg"] not in (ES256, EDDSA)
            or not isinstance(descriptor["rp_id"], str)
            or not _RP_ID_PATTERN.match(descriptor["rp_id"])
            or not isinstance(origins, list)
            or not 0 < len(origins) <= 8
            or len(set(origins)) != len(origins)
        ):
            raise PasskeyError("membership_steward_invalid")
        for origin in origins:
            # An origin must be the relying party itself or one of its
            # subdomains: browsers enforce the same rule at the ceremony.
            if not isinstance(origin, str) or not _ORIGIN_PATTERN.match(origin):
                raise PasskeyError("membership_steward_invalid")
            host = origin[len("https://") :].split(":")[0]
            if host != descriptor["rp_id"] and not host.endswith(
                "." + descriptor["rp_id"]
            ):
                raise PasskeyError("membership_steward_invalid")
        _b64(descriptor["credential_id"], maximum=1366)
        alg, public = cose_public_key(_b64(descriptor["cose_key"], maximum=512))
        if alg != descriptor["alg"]:
            raise PasskeyError("membership_steward_invalid")
        kid = (
            "steward:"
            + hashlib.sha256(domain_bytes(KEY_SCHEMA, descriptor)).hexdigest()[:32]
        )
        return cls(kind="webauthn", kid=kid, public=public, descriptor=descriptor)

    def published(self) -> str | dict[str, Any]:
        """The value an application carries as `membership.steward`."""
        if self.raw is not None:
            return str(b64url(self.raw))
        assert self.descriptor is not None
        return dict(self.descriptor)

    def verify(self, schema: str, body: Mapping[str, Any], entry: Any) -> bool:
        """Whether `entry` (a record's steward signature) signs `body`."""
        try:
            self.check(schema, body, entry)
        except PasskeyError:
            return False
        return True

    def check(self, schema: str, body: Mapping[str, Any], entry: Any) -> None:
        """Raise PasskeyError with a stable code unless `entry` signs `body`."""
        if not isinstance(entry, Mapping) or entry.get("kid") != self.kid:
            raise PasskeyError("passkey_kid_mismatch")
        if self.kind == "ed25519":
            if set(entry) != {"kid", "signature"} or not isinstance(
                entry["signature"], str
            ):
                raise PasskeyError("passkey_signature_invalid")
            try:
                self.public.verify(
                    unb64url(entry["signature"], length=64), domain_bytes(schema, body)
                )
            except (InvalidSignature, ValueError) as error:
                raise PasskeyError("passkey_signature_invalid") from error
            return
        if set(entry) != {"kid", "webauthn"}:
            raise PasskeyError("passkey_signature_invalid")
        self._check_assertion(schema, body, entry["webauthn"])

    def _check_assertion(
        self, schema: str, body: Mapping[str, Any], webauthn: Any
    ) -> None:
        assert self.descriptor is not None
        if not isinstance(webauthn, Mapping) or set(webauthn) != _WEBAUTHN_FIELDS:
            raise PasskeyError("passkey_assertion_invalid")
        batch = check_batch(webauthn["batch"])
        if batch["steward_kid"] != self.kid:
            raise PasskeyError("passkey_kid_mismatch")
        index = webauthn["index"]
        if type(index) is not int or not 0 <= index < len(batch["items"]):
            raise PasskeyError("passkey_document_not_in_batch")
        if batch["items"][index] != {
            "schema": schema,
            "sha256": document_digest(schema, body),
        }:
            raise PasskeyError("passkey_document_not_in_batch")
        self.check_ceremony(
            challenge=batch_challenge(batch),
            credential_id=webauthn["credential_id"],
            authenticator_data=webauthn["authenticator_data"],
            client_data_json=webauthn["client_data_json"],
            signature=webauthn["signature"],
        )

    def check_ceremony(
        self,
        *,
        challenge: bytes,
        credential_id: Any,
        authenticator_data: Any,
        client_data_json: Any,
        signature: Any,
    ) -> None:
        """Verify one `webauthn.get` assertion over `challenge`."""
        assert self.descriptor is not None
        if credential_id != self.descriptor["credential_id"]:
            raise PasskeyError("passkey_credential_mismatch")
        client_raw = _b64(client_data_json)
        auth_data = _b64(authenticator_data)
        raw_signature = _b64(signature, maximum=256)
        try:
            client = json.loads(client_raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise PasskeyError("passkey_client_data_invalid") from error
        if not isinstance(client, dict):
            raise PasskeyError("passkey_client_data_invalid")
        if client.get("type") != "webauthn.get":
            raise PasskeyError("passkey_ceremony_type")
        if client.get("challenge") != b64url(challenge):
            raise PasskeyError("passkey_challenge_mismatch")
        if client.get("origin") not in self.descriptor["origins"]:
            raise PasskeyError("passkey_origin_refused")
        if client.get("crossOrigin", False) is not False:
            raise PasskeyError("passkey_origin_refused")
        _check_authenticator_data(auth_data, self.descriptor["rp_id"])
        signed = auth_data + hashlib.sha256(client_raw).digest()
        try:
            if self.descriptor["alg"] == ES256:
                self.public.verify(raw_signature, signed, ec.ECDSA(hashes.SHA256()))
            else:
                self.public.verify(raw_signature, signed)
        except (InvalidSignature, ValueError) as error:
            raise PasskeyError("passkey_signature_invalid") from error


def _check_authenticator_data(auth_data: bytes, rp_id: str) -> int:
    if len(auth_data) < 37:
        raise PasskeyError("passkey_authenticator_data_invalid")
    if auth_data[:32] != hashlib.sha256(rp_id.encode("ascii")).digest():
        raise PasskeyError("passkey_rp_mismatch")
    flags = auth_data[32]
    if not flags & FLAG_UP:
        raise PasskeyError("passkey_user_not_present")
    if not flags & FLAG_UV:
        raise PasskeyError("passkey_user_not_verified")
    # The signature counter (bytes 33..36) is deliberately not compared:
    # synced passkeys report zero and verification never keeps state.
    return flags


# -- batches ---------------------------------------------------------------------


def document_digest(schema: str, body: Mapping[str, Any]) -> str:
    """The digest a batch lists for one document: SHA-256 of its signing preimage."""
    return hashlib.sha256(domain_bytes(schema, body)).hexdigest()


def batch_body(
    *,
    steward_kid: str,
    documents: Sequence[tuple[str, Mapping[str, Any]]],
    issued_at_ms: int,
) -> dict[str, Any]:
    """A batch listing every document one assertion approves, in order."""
    batch = {
        "schema": BATCH_SCHEMA,
        "steward_kid": steward_kid,
        "issued_at_ms": issued_at_ms,
        "items": [
            {"schema": schema, "sha256": document_digest(schema, body)}
            for schema, body in documents
        ],
    }
    return check_batch(batch)


def check_batch(batch: Any) -> dict[str, Any]:
    if not isinstance(batch, Mapping) or set(batch) != _BATCH_FIELDS:
        raise PasskeyError("passkey_batch_invalid")
    items = batch["items"]
    issued = batch["issued_at_ms"]
    if (
        batch["schema"] != BATCH_SCHEMA
        or not isinstance(batch["steward_kid"], str)
        or not 0 < len(batch["steward_kid"]) <= 240
        or type(issued) is not int
        or issued < 0
        or not isinstance(items, list)
        or not 0 < len(items) <= MAX_BATCH
    ):
        raise PasskeyError("passkey_batch_invalid")
    for item in items:
        if (
            not isinstance(item, Mapping)
            or set(item) != {"schema", "sha256"}
            or not isinstance(item["schema"], str)
            or not _SCHEMA_NAME.match(item["schema"])
            or not isinstance(item["sha256"], str)
            or not _DIGEST.match(item["sha256"])
        ):
            raise PasskeyError("passkey_batch_invalid")
    if len({(item["schema"], item["sha256"]) for item in items}) != len(items):
        raise PasskeyError("passkey_batch_invalid")
    return dict(batch)


def batch_challenge(batch: Mapping[str, Any]) -> bytes:
    """The WebAuthn challenge for a batch: SHA-256 of its signing preimage."""
    return hashlib.sha256(domain_bytes(BATCH_SCHEMA, batch)).digest()


# -- registration ----------------------------------------------------------------


def key_from_registration(
    registration: Mapping[str, Any],
    *,
    rp_id: str,
    origins: Sequence[str],
    challenge: bytes | None = None,
) -> dict[str, Any]:
    """Pin the public key a `webauthn.create` registration produced.

    Attestation is not evaluated: the key is trusted because the steward sends
    the registration through their own conversation and an operator pins it.
    The ceremony must still match the relying party and an allowed origin and
    carry user presence and verification. With `challenge` (a server-issued
    registration, such as a steward recovery) the ceremony must answer it.
    """
    if (
        not isinstance(registration, Mapping)
        or registration.get("schema") != REGISTRATION_SCHEMA
    ):
        raise PasskeyError("passkey_registration_invalid")
    client_raw = _b64(registration.get("client_data_json"))
    try:
        client = json.loads(client_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise PasskeyError("passkey_client_data_invalid") from error
    if not isinstance(client, dict) or client.get("type") != "webauthn.create":
        raise PasskeyError("passkey_ceremony_type")
    if challenge is not None and client.get("challenge") != b64url(challenge):
        raise PasskeyError("passkey_challenge_mismatch")
    if (
        client.get("origin") not in list(origins)
        or client.get("crossOrigin", False) is not False
    ):
        raise PasskeyError("passkey_origin_refused")
    attestation, _ = cbor_decode(
        _b64(registration.get("attestation_object"), maximum=16384)
    )
    if not isinstance(attestation, dict) or not isinstance(
        attestation.get("authData"), bytes
    ):
        raise PasskeyError("passkey_registration_invalid")
    auth_data = attestation["authData"]
    flags = _check_authenticator_data(auth_data, rp_id)
    if not flags & FLAG_AT or len(auth_data) < 55:
        raise PasskeyError("passkey_registration_invalid")
    length = int.from_bytes(auth_data[53:55], "big")
    credential_id = auth_data[55 : 55 + length]
    if len(credential_id) != length or length == 0:
        raise PasskeyError("passkey_registration_invalid")
    _, end = cbor_decode(auth_data[55 + length :], prefix=True)
    cose = auth_data[55 + length : 55 + length + end]
    if b64url(credential_id) != registration.get("credential_id"):
        raise PasskeyError("passkey_credential_mismatch")
    return key_descriptor(
        cose_key=cose, credential_id=credential_id, rp_id=rp_id, origins=origins
    )


# -- signing requests (what the signing page shows) and their assertions ----------


def signing_request(
    key: StewardKey,
    documents: Sequence[tuple[str, Mapping[str, Any]]],
    *,
    issued_at_ms: int,
) -> dict[str, Any]:
    """The public file the signing page loads: key, batch and the documents."""
    if key.descriptor is None:
        raise PasskeyError("membership_steward_invalid")
    batch = batch_body(
        steward_kid=key.kid, documents=documents, issued_at_ms=issued_at_ms
    )
    return {
        "schema": REQUEST_SCHEMA,
        "steward_key": dict(key.descriptor),
        "batch": batch,
        "batch_sha256": batch_challenge(batch).hex(),
        "documents": [{"schema": s, "body": dict(b)} for s, b in documents],
    }


def steward_entries(
    key: StewardKey, request: Mapping[str, Any], assertion: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """One verified steward signature per document of a signed request."""
    if not isinstance(assertion, Mapping) or set(assertion) - {"user_handle"} != {
        "schema",
        "batch_sha256",
        "credential_id",
        "authenticator_data",
        "client_data_json",
        "signature",
    }:
        raise PasskeyError("passkey_assertion_invalid")
    batch = check_batch(request.get("batch"))
    if (
        assertion["schema"] != ASSERTION_SCHEMA
        or assertion["batch_sha256"] != batch_challenge(batch).hex()
    ):
        raise PasskeyError("passkey_challenge_mismatch")
    documents = request.get("documents")
    if not isinstance(documents, list) or len(documents) != len(batch["items"]):
        raise PasskeyError("passkey_batch_invalid")
    entries = []
    for index, document in enumerate(documents):
        entry = {
            "kid": key.kid,
            "webauthn": {
                "batch": batch,
                "index": index,
                "credential_id": assertion["credential_id"],
                "authenticator_data": assertion["authenticator_data"],
                "client_data_json": assertion["client_data_json"],
                "signature": assertion["signature"],
            },
        }
        key.check(document["schema"], document["body"], entry)
        entries.append(entry)
    return entries


# -- operator command ------------------------------------------------------------


def _load(path: str) -> Any:
    return json.loads(Path(path).read_bytes())


def _write(value: Any) -> None:
    sys.stdout.write(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def _undelivered(pinned: StewardKey, publication: Any) -> int:
    """Name what a host that starts from the pinned key could not adopt; how many.

    A help for whoever publishes: it says what still has to be signed again. It
    never says that a decision arrived: each host answers that for itself.
    """
    from .mailbox import PUBLICATION_BYTES, active_body_keys
    from .operator_messaging import public_authority_history
    from .tribe_membership import MembershipRegistry

    if (
        not isinstance(publication, Mapping)
        or not isinstance(publication.get("membership"), list)
        or not publication["membership"]
    ):
        raise PasskeyError("steward_publication_invalid")
    bodies: dict[str, dict[str, bytes]] = {}
    for authority in publication.get("authorities", []):
        try:
            active = public_authority_history(
                authority["document"], authority["history"]
            ).active
        except Exception as error:
            raise PasskeyError("steward_publication_invalid") from error
        bodies[active.manifest.being_ref] = active_body_keys(active)
    empty = MembershipRegistry(
        None,
        steward=pinned.published(),
        author_keys=lambda being: bodies.get(being, {}),
    )
    pending, refused = empty.arrival([], publication["membership"])
    for record_id, signers in pending.items():
        who = " and ".join(signers)
        sys.stderr.write(f"PENDING {record_id}: {who} must sign it again\n")
    for record_id, code in refused.items():
        sys.stderr.write(f"PENDING {record_id}: refused, {code}\n")
    total = len(set(pending) | set(refused))
    size = len(canonical_bytes(dict(publication)))
    if size > PUBLICATION_BYTES:
        sys.stderr.write(
            f"PENDING all: {size} bytes, a host reads {PUBLICATION_BYTES} at most\n"
        )
        total = len(publication["membership"])
    sys.stderr.write(
        f"{len(publication['membership'])} records published, {total} pending."
        " A removal is in force on a host only when that host publishes it.\n"
    )
    return total


def _retirement_request(arguments: argparse.Namespace) -> dict[str, Any]:
    """One request with a key's retirement and the removals to sign again.

    A lost key may have signed admissions the steward never made: they are named
    on stderr and enter the request only when asked for.
    """
    from .tribe_membership import (
        MembershipError,
        credential_body,
        signed_by_steward_key,
        steward_key,
    )

    signer = StewardKey.parse(_load(arguments.key))
    retiring = StewardKey.parse(_load(arguments.retire))
    if signer.kid == retiring.kid:
        raise PasskeyError("steward_retire_needs_another_key")
    pinned = StewardKey.parse(_load(arguments.pinned))
    # What is pending already. It never holds back the retirement.
    try:
        try:
            publication = _load(arguments.publication)
        except (OSError, ValueError) as error:
            raise PasskeyError("steward_publication_invalid") from error
        _undelivered(pinned, publication)
    except PasskeyError as error:
        if not arguments.key_only:
            raise
        sys.stderr.write(f"{error.code}: nothing but the retirement was looked at\n")
        publication = {"membership": []}
    try:
        listed = signed_by_steward_key(publication["membership"], retiring.kid)
        documents = [
            credential_body(
                tribe_ref=arguments.tribe_ref,
                steward_kid=pinned.kid,
                action="retire",
                credential=retiring.published(),
                issued_at_ms=arguments.issued_at_ms,
            )
        ]
    except MembershipError as error:
        raise PasskeyError(error.code) from error
    included = ["credentials", "removals"]
    if arguments.with_admissions:
        included.append("admissions")
    if arguments.key_only:
        included = []
    for kind, bodies in listed.items():
        if kind in included:
            documents.extend(bodies)
        for body in bodies:
            name = (
                f"{body['action']} {steward_key(body['credential']).kid}"
                if kind == "credentials"
                else f"{body['admission_id']} {body.get('home') or body['being_ref']}"
            )
            state = "signed again here" if kind in included else "NOT signed again"
            sys.stderr.write(f"{kind}: {name} ({body['tribe_ref']}): {state}\n")
    if len(documents) > MAX_BATCH:
        sys.stderr.write(
            f"{len(documents)} documents, {MAX_BATCH} at most in one request;"
            " --key-only signs the retirement alone\n"
        )
        raise PasskeyError("passkey_batch_invalid")
    return signing_request(
        signer,
        [(body["schema"], body) for body in documents],
        issued_at_ms=arguments.issued_at_ms,
    )


def main(argv: list[str] | None = None) -> int:
    """Public-data steps around the steward's signing page; no key material."""
    parser = argparse.ArgumentParser(prog="python -m daimon_matrix.steward_passkey")
    commands = parser.add_subparsers(dest="command", required=True)
    key = commands.add_parser("key", help="pin the key from a page registration")
    key.add_argument("--registration", required=True)
    key.add_argument("--rp-id", required=True)
    key.add_argument("--origin", action="append", required=True)
    request = commands.add_parser(
        "request", help="the founder-pair policy and admissions to sign"
    )
    request.add_argument("--key", required=True, help="steward key descriptor")
    request.add_argument("--tribe-ref", required=True)
    request.add_argument("--co-signer-being-ref")
    request.add_argument(
        "--members",
        required=True,
        help="JSON list of {being_ref, authority_manifest_hash, home, endpoint}",
    )
    request.add_argument("--issued-at-ms", type=int, required=True)
    retire = commands.add_parser(
        "retire", help="the retirement of a steward key and what it had signed"
    )
    retire.add_argument("--key", required=True, help="descriptor of the key that signs")
    retire.add_argument("--retire", required=True, help="the key to retire, published")
    check = commands.add_parser(
        "check", help="what a current host publishes that has to be signed again"
    )
    for command in (retire, check):
        command.add_argument(
            "--pinned", required=True, help="the steward key hosts start from"
        )
        command.add_argument(
            "--publication",
            required=True,
            help="GET /dm-mailbox/v1/bindings of a current host of the co-signer",
        )
    retire.add_argument("--tribe-ref", required=True)
    retire.add_argument("--issued-at-ms", type=int, required=True)
    chosen = retire.add_mutually_exclusive_group()
    chosen.add_argument(
        "--with-admissions",
        action="store_true",
        help="also sign again the admissions it had signed, once reviewed",
    )
    chosen.add_argument(
        "--key-only", action="store_true", help="sign the retirement and nothing else"
    )
    attach = commands.add_parser(
        "attach", help="records with the steward signature from an assertion"
    )
    attach.add_argument("--request", required=True)
    attach.add_argument("--assertion", required=True)
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "key":
            descriptor = key_from_registration(
                _load(arguments.registration),
                rp_id=arguments.rp_id,
                origins=arguments.origin,
            )
            _write(
                {"steward": descriptor, "steward_kid": StewardKey.parse(descriptor).kid}
            )
        elif arguments.command == "request":
            from .tribe_membership import admission_body, policy_body

            steward = StewardKey.parse(_load(arguments.key))
            documents = [
                policy_body(
                    tribe_ref=arguments.tribe_ref,
                    steward_kid=steward.kid,
                    co_signer_being_ref=arguments.co_signer_being_ref,
                    issued_at_ms=arguments.issued_at_ms,
                )
            ]
            for member in _load(arguments.members):
                documents.append(
                    admission_body(
                        tribe_ref=arguments.tribe_ref,
                        admission_id=member.get("admission_id") or str(uuid.uuid4()),
                        being_ref=member["being_ref"],
                        authority_manifest_hash=member["authority_manifest_hash"],
                        home=member["home"],
                        endpoint=member.get("endpoint"),
                        issued_at_ms=arguments.issued_at_ms,
                    )
                )
            _write(
                signing_request(
                    steward,
                    [(body["schema"], body) for body in documents],
                    issued_at_ms=arguments.issued_at_ms,
                )
            )
        elif arguments.command == "retire":
            _write(_retirement_request(arguments))
        elif arguments.command == "check":
            pinned = StewardKey.parse(_load(arguments.pinned))
            return 1 if _undelivered(pinned, _load(arguments.publication)) else 0
        else:
            signed = _load(arguments.request)
            steward = StewardKey.parse(signed["steward_key"])
            entries = steward_entries(steward, signed, _load(arguments.assertion))
            _write(
                [
                    {"record": document["body"], "signatures": {"steward": entry}}
                    for document, entry in zip(
                        signed["documents"], entries, strict=True
                    )
                ]
            )
    except PasskeyError as error:
        sys.stderr.write(error.code + "\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
