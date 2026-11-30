"""Sealed-envelope wire encoding, cryptography and durable ciphertext storage."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import secrets
import sqlite3
import stat
import uuid
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any, Final, Protocol, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

from .canonical import CanonicalError, b64url, canonical_bytes, unb64url

SCHEMA: Final = "dm.sealed-delivery/v1"
PROFILE: Final = "HPKE-X25519-HKDF-SHA256-CHACHA20POLY1305+ED25519+JCS/v1"
AUTH_SCHEMA: Final = "dm.disclosure-authorization-input/v1"
PAYLOAD_AAD_DOMAIN: Final = b"dm.sealed-delivery/payload-aad/v1\x00"
CEK_WRAP_DOMAIN: Final = b"dm.sealed-delivery/cek-wrap/v1\x00"
SIGNATURE_DOMAIN: Final = b"dm.sealed-delivery/signature/v1\x00"
MAX_ENVELOPE_BYTES: Final = 4 * 1024 * 1024
MAX_EVENT_BYTES: Final = 1024 * 1024
MAX_RECIPIENTS: Final = 256
MAX_TTL_MS: Final = 24 * 60 * 60 * 1000
_SUITE: Final = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305)


class SealedDeliveryError(ValueError):
    """Stable fail-closed error; details do not reveal recipient/key state."""

    def __init__(self) -> None:
        super().__init__("sealed_delivery_rejected")


class SealedDeliveryConflict(SealedDeliveryError):
    """A request identifier was reused for different immutable input."""


def _reject() -> SealedDeliveryError:
    return SealedDeliveryError()


def _closed(value: Any, fields: set[str]) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise _reject()
    return value


def _text(value: Any, *, maximum: int = 512) -> str:
    if not isinstance(value, str) or not value or len(value.encode()) > maximum:
        raise _reject()
    return value


def _uint(value: Any) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 0
        or value > 2**53 - 1
    ):
        raise _reject()
    return value


def _uuid(value: Any) -> str:
    text = _text(value, maximum=36)
    try:
        parsed = uuid.UUID(text)
    except (ValueError, AttributeError) as exception:
        raise _reject() from exception
    if str(parsed) != text or parsed.variant != uuid.RFC_4122:
        raise _reject()
    return text


def _hex_hash(value: Any) -> str:
    text = _text(value, maximum=64)
    if len(text) != 64 or any(
        character not in "0123456789abcdef" for character in text
    ):
        raise _reject()
    return text


def _sender(value: Any) -> Mapping[str, Any]:
    row = _closed(
        value,
        {
            "being_ref",
            "credential_id",
            "embodiment_id",
            "incarnation_id",
            "signing_kid",
        },
    )
    _text(row["being_ref"])
    _text(row["credential_id"])
    _text(row["embodiment_id"])
    _text(row["incarnation_id"])
    _text(row["signing_kid"])
    return row


def _recipient(value: Any, *, wrapped: bool) -> Mapping[str, Any]:
    fields = {"being_ref", "credential_id", "embodiment_id", "encryption_kid"}
    if wrapped:
        fields |= {"enc", "wrapped_cek"}
    row = _closed(value, fields)
    for field in ("being_ref", "credential_id", "embodiment_id", "encryption_kid"):
        _text(row[field])
    if wrapped:
        unb64url(cast(str, row["enc"]), length=32)
        unb64url(cast(str, row["wrapped_cek"]), length=48)
    return row


def _recipient_key(value: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        cast(str, value["being_ref"]),
        cast(str, value["embodiment_id"]),
        cast(str, value["encryption_kid"]),
    )


def _reduced(value: Mapping[str, Any]) -> dict[str, Any]:
    return {
        field: copy.deepcopy(value[field])
        for field in ("being_ref", "credential_id", "embodiment_id", "encryption_kid")
    }


def _protected(envelope: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema": envelope["schema"],
        "profile": envelope["profile"],
        "delivery_id": envelope["delivery_id"],
        "event_id": envelope["event_id"],
        "event_hash": envelope["event_hash"],
        "sensitivity": envelope["sensitivity"],
        "authorization_id": envelope["authorization_id"],
        "evidence_hash": envelope["evidence_hash"],
        "issued_at_ms": envelope["issued_at_ms"],
        "expires_at_ms": envelope["expires_at_ms"],
        "sender": copy.deepcopy(envelope["sender"]),
        "recipients": [_reduced(row) for row in envelope["recipients"]],
    }


def _hpke_info(protected: Mapping[str, Any], recipient: Mapping[str, Any]) -> bytes:
    return CEK_WRAP_DOMAIN + canonical_bytes(
        {"protected": protected, "recipient": _reduced(recipient)}
    )


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise _reject()
        value[key] = item
    return value


def _parse(raw: bytes) -> Mapping[str, Any]:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_ENVELOPE_BYTES:
        raise _reject()
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object)
        if not isinstance(value, Mapping) or canonical_bytes(value) != raw:
            raise _reject()
        return value
    except (
        CanonicalError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        TypeError,
    ) as exception:
        raise _reject() from exception


class DeliveryCustody(Protocol):
    """Private operations for the sealed-delivery profile, not a raw signer."""

    def sign(self, key_id: str, unsigned: Mapping[str, Any]) -> bytes: ...

    def unwrap(self, key_id: str, combined: bytes, info: bytes) -> bytes: ...


def seal_payload(
    base: Mapping[str, Any],
    plaintext: bytes,
    recipient_keys: Iterable[tuple[Mapping[str, Any], X25519PublicKey]],
    custody: DeliveryCustody,
) -> bytes:
    """Encrypt canonical bytes for the already selected and verified recipients."""
    sender = base["sender"]
    protected = _protected(base)
    cek = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    if len(cek) != 32 or len(nonce) != 12:
        raise _reject()
    ciphertext = ChaCha20Poly1305(cek).encrypt(
        nonce, plaintext, PAYLOAD_AAD_DOMAIN + canonical_bytes(protected)
    )
    wrapped_rows: list[dict[str, Any]] = []
    for row, public in recipient_keys:
        combined = _SUITE.encrypt(cek, public, info=_hpke_info(protected, row))
        if len(combined) != 80:
            raise _reject()
        wrapped_rows.append(
            {
                **row,
                "enc": b64url(combined[:32]),
                "wrapped_cek": b64url(combined[32:]),
            }
        )
    unsigned = {
        **base,
        "recipients": wrapped_rows,
        "payload": {"nonce": b64url(nonce), "ciphertext": b64url(ciphertext)},
    }
    signature = custody.sign(cast(str, sender["signing_kid"]), unsigned)
    envelope = {
        **unsigned,
        "signature": {
            "alg": "Ed25519",
            "kid": sender["signing_kid"],
            "role": "delivery-authorization",
            "value": b64url(signature),
        },
    }
    raw = canonical_bytes(envelope)
    if len(raw) > MAX_ENVELOPE_BYTES:
        raise _reject()
    return raw


def open_payload(
    envelope: Mapping[str, Any], row: Mapping[str, Any], custody: DeliveryCustody
) -> Mapping[str, Any]:
    """Decrypt an authenticated envelope for its already selected local row."""
    protected = _protected(envelope)
    cek = custody.unwrap(
        cast(str, row["encryption_kid"]),
        unb64url(cast(str, row["enc"]), length=32)
        + unb64url(cast(str, row["wrapped_cek"]), length=48),
        _hpke_info(protected, row),
    )
    if len(cek) != 32:
        raise _reject()
    payload = cast(Mapping[str, Any], envelope["payload"])
    try:
        plaintext = ChaCha20Poly1305(cek).decrypt(
            unb64url(cast(str, payload["nonce"]), length=12),
            unb64url(cast(str, payload["ciphertext"])),
            PAYLOAD_AAD_DOMAIN + canonical_bytes(protected),
        )
    except (InvalidTag, ValueError) as exception:
        raise _reject() from exception
    if not plaintext or len(plaintext) > MAX_EVENT_BYTES:
        raise _reject()
    event = json.loads(plaintext, object_pairs_hook=_unique_object)
    if not isinstance(event, Mapping) or canonical_bytes(event) != plaintext:
        raise _reject()
    return event


class EnvelopeStore:
    """Durable request-id to immutable ciphertext mapping (DELETE/FULL SQLite)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(os.path.abspath(path))
        self._prepare_path()
        connection = self._connect()
        try:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS envelopes ("
                "request_id TEXT PRIMARY KEY, plan_hash TEXT NOT NULL, "
                "envelope BLOB NOT NULL, envelope_hash TEXT NOT NULL)"
            )
        finally:
            connection.close()

    def _prepare_path(self) -> None:
        if self.path.parent.is_symlink():
            raise _reject()
        info = self.path.parent.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            raise _reject()
        ancestor = self.path.parent
        while ancestor != ancestor.parent:
            if ancestor.is_symlink():
                raise _reject()
            ancestor = ancestor.parent
        try:
            file_info = self.path.lstat()
        except FileNotFoundError:
            descriptor = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            os.close(descriptor)
            return
        if (
            stat.S_ISLNK(file_info.st_mode)
            or not stat.S_ISREG(file_info.st_mode)
            or file_info.st_uid != os.geteuid()
            or stat.S_IMODE(file_info.st_mode) & 0o077
        ):
            raise _reject()

    def _connect(self) -> sqlite3.Connection:
        self._prepare_path()
        connection = sqlite3.connect(self.path, isolation_level=None, timeout=30)
        try:
            mode = connection.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            connection.execute("PRAGMA synchronous=FULL")
            synchronous = connection.execute("PRAGMA synchronous").fetchone()[0]
            if str(mode).lower() != "delete" or synchronous != 2:
                raise _reject()
            return connection
        except BaseException:
            connection.close()
            raise

    def get_or_create(
        self, request_id: str, plan_hash: str, factory: Callable[[], bytes]
    ) -> bytes:
        _uuid(request_id)
        _hex_hash(plan_hash)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT plan_hash, envelope, envelope_hash FROM envelopes "
                "WHERE request_id = ?",
                (request_id,),
            ).fetchone()
            if row is not None:
                if row[0] != plan_hash or hashlib.sha256(row[1]).hexdigest() != row[2]:
                    raise SealedDeliveryConflict()
                connection.commit()
                return cast(bytes, row[1])
            envelope = factory()
            parsed = _parse(envelope)
            if parsed["schema"] != SCHEMA:
                raise _reject()
            envelope_hash = hashlib.sha256(envelope).hexdigest()
            connection.execute(
                "INSERT INTO envelopes(request_id, plan_hash, envelope, envelope_hash) "
                "VALUES (?, ?, ?, ?)",
                (request_id, plan_hash, envelope, envelope_hash),
            )
            connection.commit()
            return envelope
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()
