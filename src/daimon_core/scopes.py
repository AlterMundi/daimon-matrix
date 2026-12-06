"""Signed scope exchange documents and replay-safe storage."""

from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from typing import Any, Final, Protocol, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import CanonicalError, b64url, canonical_bytes, unb64url
from .identity import ControlState, VerificationError, verify_embodiment_credential
from .ledger import ManifestView
from .weave import WeaveProtocolError

ME_SCHEMA: Final = "dm.scope.me/v1"
WE_SCHEMA: Final = "dm.scope.we/v1"
DIFF_SCHEMA: Final = "dm.scope.we-diff/v1"
RESOLUTION_SCHEMA: Final = "dm.scope-resolution/v1"
RESOLUTION_DOMAIN: Final = b"daimon/scope-resolution/v1\x00"
SYNC_PLAN_SCHEMA: Final = "dm.scope.sync-plan/v1"
FANOUT_SCHEMA: Final = "dm.scope.fanout/v1"
REQUEST_SCHEMA: Final = "dm.scope.request/v1"
RESPONSE_SCHEMA: Final = "dm.scope.response/v1"
REQUEST_DOMAIN: Final = b"daimon/scope-request/v1\x00"
RESPONSE_DOMAIN: Final = b"daimon/scope-response/v1\x00"
MAX_CAPABILITIES: Final = 256
MAX_FANOUT_TARGETS: Final = 256
MAX_RESPONSE_BYTES: Final = 1024 * 1024
MAX_DEADLINE_SPAN_MS: Final = 60_000


class ScopeAuthority(Protocol):
    @property
    def manifest(self) -> ManifestView: ...

    @property
    def state(self) -> ControlState: ...

    @property
    def credentials(self) -> Mapping[str, Mapping[str, Any]]: ...

    def validate_origin(
        self, origin: Mapping[str, Any], *, require_active: bool = False
    ) -> Mapping[str, Any]: ...


class ScopeSigner(Protocol):
    @property
    def seed(self) -> bytes: ...

    @property
    def key_id(self) -> str: ...


class ScopeContext(Protocol):
    @property
    def authority(self) -> ScopeAuthority: ...

    @property
    def local_origin(self) -> Mapping[str, str]: ...

    def clock(self) -> int: ...


class ScopeLedger(Protocol):
    def initialize(self) -> None: ...

    def _database(self) -> AbstractContextManager[sqlite3.Connection]: ...


class ScopeError(ValueError):
    """Scope resolution failed without widening authority."""

    def __init__(self, code: str, *, retryable: bool = False) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable


# Every scope named by the foundation (docs/foundation/daimon-matrix.md), with
# what this implementation serves for it. The table is the single source for the
# CLI and MCP scope enums and for `unsupported_scope` answers: a foundation scope
# that is not implemented is a recognized name answered as unsupported, never
# mapped to another scope. `resolve` marks the target-plan view of
# `scope.resolve`, `discovery` its discovery view; `served_by` names the
# methods that answer the scope today (the foundation's own sub-names such as
# `/we.incoming` and `/we.pull` are served by `we.preview` and `we.sync.pull`).
SCOPE_IMPLEMENTED: Final = "implemented"
SCOPE_PARTIAL: Final = "partial"
SCOPE_UNSUPPORTED: Final = "unsupported"


@dataclass(frozen=True)
class FoundationScope:
    name: str
    state: str
    resolve: bool = False
    discovery: bool = False
    served_by: tuple[str, ...] = ()


FOUNDATION_SCOPES: Final[tuple[FoundationScope, ...]] = (
    FoundationScope("/me", SCOPE_IMPLEMENTED, resolve=True, served_by=("scope.me",)),
    FoundationScope(
        "/we",
        SCOPE_IMPLEMENTED,
        resolve=True,
        discovery=True,
        served_by=(
            "scope.we",
            "scope.we.diff",
            "scope.we.sync-plan",
            "we.diff",
            "we.preview",
            "we.sync.pull",
        ),
    ),
    FoundationScope(
        "/source",
        SCOPE_PARTIAL,
        served_by=("source.pull", "source.incoming", "source.status"),
    ),
    FoundationScope("/species", SCOPE_PARTIAL, served_by=("species.incoming",)),
    FoundationScope("/here", SCOPE_IMPLEMENTED, discovery=True),
    FoundationScope("/near", SCOPE_UNSUPPORTED),
    FoundationScope("/all", SCOPE_IMPLEMENTED, discovery=True),
    FoundationScope("/realm", SCOPE_PARTIAL, served_by=("scope.me",)),
    FoundationScope("/perceptors", SCOPE_UNSUPPORTED),
    FoundationScope("/actuators", SCOPE_UNSUPPORTED),
    FoundationScope("/integrators", SCOPE_UNSUPPORTED),
    FoundationScope("/human", SCOPE_UNSUPPORTED),
    FoundationScope(
        "/tribe", SCOPE_IMPLEMENTED, resolve=True, served_by=("scope.tribe",)
    ),
    FoundationScope("/everyone", SCOPE_UNSUPPORTED),
)
SCOPE_REGISTRY: Final[Mapping[str, FoundationScope]] = {
    row.name: row for row in FOUNDATION_SCOPES
}
SCOPE_NAMES: Final[tuple[str, ...]] = tuple(row.name for row in FOUNDATION_SCOPES)
RESOLVE_SCOPES: Final = frozenset(row.name for row in FOUNDATION_SCOPES if row.resolve)
DISCOVERY_SCOPES: Final = frozenset(
    row.name for row in FOUNDATION_SCOPES if row.discovery
)


def foundation_scope(name: Any, *, view: str) -> FoundationScope:
    """The registered scope a request names, or the refusal it gets.

    A name outside the foundation is `unknown_scope`; a foundation scope the
    requested view does not serve is `unsupported_scope` (target plan) or
    `unsupported_discovery_scope` (discovery), with no fallback to another scope.
    """
    row = SCOPE_REGISTRY.get(name) if isinstance(name, str) else None
    if row is None:
        raise ScopeError("unknown_scope")
    if view == "discovery":
        if not row.discovery:
            raise ScopeError("unsupported_discovery_scope")
    elif not row.resolve:
        raise ScopeError("unsupported_scope")
    return row


def _text(value: Any, code: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or not 1 <= len(value.encode()) <= maximum:
        raise ScopeError(code)
    return value


def _uuid_text(value: Any, code: str) -> str:
    import uuid

    text = _text(value, code, 36)
    try:
        if str(uuid.UUID(text)) != text:
            raise ScopeError(code)
    except ValueError as exception:
        raise ScopeError(code) from exception
    return text


def _closed(value: Any, fields: set[str], code: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ScopeError(code)
    return value


def _uint(value: Any, code: str, *, minimum: int = 0) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not minimum <= value <= 2**53 - 1
    ):
        raise ScopeError(code)
    return value


def _hash(value: Any, code: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ScopeError(code)
    return value


def _origin(value: Any) -> dict[str, str]:
    row = _closed(
        value,
        {"body_ref", "embodiment_id", "incarnation_id", "principal_id"},
        "invalid_scope_origin",
    )
    return {
        field: _text(row[field], "invalid_scope_origin")
        for field in ("body_ref", "embodiment_id", "incarnation_id", "principal_id")
    }


def _signature(value: Any) -> Mapping[str, str]:
    row = _closed(value, {"alg", "kid", "value"}, "invalid_scope_signature")
    if row["alg"] != "Ed25519":
        raise ScopeError("invalid_scope_signature")
    kid = _text(row["kid"], "invalid_scope_signature", 128)
    signature = _text(row["value"], "invalid_scope_signature", 128)
    try:
        unb64url(signature, length=64)
    except CanonicalError as exception:
        raise ScopeError("invalid_scope_signature") from exception
    return {"alg": "Ed25519", "kid": kid, "value": signature}


def _sign(
    core: Mapping[str, Any], signer: ScopeSigner, domain: bytes
) -> dict[str, Any]:
    if len(signer.seed) != 32:
        raise ScopeError("invalid_scope_signer")
    content_hash = hashlib.sha256(domain + canonical_bytes(core)).hexdigest()
    signature = Ed25519PrivateKey.from_private_bytes(signer.seed).sign(
        domain + bytes.fromhex(content_hash)
    )
    return {
        **copy.deepcopy(dict(core)),
        "content_hash": content_hash,
        "signature": {
            "alg": "Ed25519",
            "kid": signer.key_id,
            "value": b64url(signature),
        },
    }


def _verify_signed(
    value: Mapping[str, Any],
    *,
    core_fields: set[str],
    domain: bytes,
    authority: ScopeAuthority,
    at_ms: int,
) -> dict[str, Any]:
    row = _closed(
        value,
        core_fields | {"content_hash", "signature"},
        "invalid_scope_document",
    )
    core = {
        key: copy.deepcopy(item)
        for key, item in row.items()
        if key not in {"content_hash", "signature"}
    }
    expected = hashlib.sha256(domain + canonical_bytes(core)).hexdigest()
    if _hash(row["content_hash"], "invalid_scope_hash") != expected:
        raise ScopeError("scope_hash_mismatch")
    signature = _signature(row["signature"])
    origin = cast(
        Mapping[str, Any],
        core["requester"] if "requester" in core else core["responder"],
    )
    try:
        member = authority.validate_origin(origin, require_active=True)
        credential = authority.credentials[member["embodiment_credential_id"]]
        credential_body = verify_embodiment_credential(
            credential, authority.state, at_ms=at_ms
        )
        signing = credential_body["signing_key"]
        principals = {
            item["principal_id"] for item in credential_body["transport_principals"]
        }
        if (
            signature["kid"] != signing["key_id"]
            or origin["principal_id"] not in principals
        ):
            raise ScopeError("scope_signer_mismatch")
        Ed25519PublicKey.from_public_bytes(
            unb64url(signing["public"], length=32)
        ).verify(
            unb64url(signature["value"], length=64),
            domain + bytes.fromhex(expected),
        )
    except (
        InvalidSignature,
        CanonicalError,
        KeyError,
        VerificationError,
        WeaveProtocolError,
    ) as exception:
        raise ScopeError("scope_signature_rejected") from exception
    return copy.deepcopy(dict(row))


REQUEST_FIELDS: Final = {
    "being_ref",
    "deadline_ms",
    "issued_at_ms",
    "manifest_hash",
    "max_response_bytes",
    "request_id",
    "requester",
    "schema",
    "scope",
}
RESPONSE_FIELDS: Final = {
    "being_ref",
    "completed_at_ms",
    "content",
    "error",
    "manifest_hash",
    "request_hash",
    "request_id",
    "responder",
    "schema",
    "status",
}


def create_scope_request(
    resolver: ScopeContext,
    signer: ScopeSigner,
    *,
    request_id: str,
    deadline_ms: int,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
) -> dict[str, Any]:
    request_id = _uuid_text(request_id, "invalid_scope_request_id")
    now = _uint(resolver.clock(), "invalid_scope_time")
    deadline = _uint(deadline_ms, "invalid_scope_deadline", minimum=now + 1)
    if deadline - now > MAX_DEADLINE_SPAN_MS:
        raise ScopeError("invalid_scope_deadline")
    maximum = _uint(max_response_bytes, "invalid_scope_response_limit", minimum=1)
    if maximum > MAX_RESPONSE_BYTES:
        raise ScopeError("invalid_scope_response_limit")
    core = {
        "schema": REQUEST_SCHEMA,
        "request_id": request_id,
        "being_ref": resolver.authority.manifest.being_ref,
        "manifest_hash": resolver.authority.manifest.digest,
        "requester": resolver.local_origin,
        "scope": "/me",
        "issued_at_ms": now,
        "deadline_ms": deadline,
        "max_response_bytes": maximum,
    }
    return _sign(core, signer, REQUEST_DOMAIN)


def validate_scope_request(
    value: Any, authority: ScopeAuthority, *, now_ms: int
) -> dict[str, Any]:
    now_ms = _uint(now_ms, "invalid_scope_time")
    if not isinstance(value, Mapping):
        raise ScopeError("invalid_scope_request")
    row = _verify_signed(
        value,
        core_fields=REQUEST_FIELDS,
        domain=REQUEST_DOMAIN,
        authority=authority,
        at_ms=_uint(value.get("issued_at_ms"), "invalid_scope_request"),
    )
    if (
        row["schema"] != REQUEST_SCHEMA
        or row["being_ref"] != authority.manifest.being_ref
        or row["manifest_hash"] != authority.manifest.digest
        or row["scope"] != "/me"
    ):
        raise ScopeError("scope_authority_mismatch")
    _uuid_text(row["request_id"], "invalid_scope_request")
    _origin(row["requester"])
    issued = _uint(row["issued_at_ms"], "invalid_scope_request")
    deadline = _uint(row["deadline_ms"], "invalid_scope_request", minimum=issued + 1)
    maximum = _uint(row["max_response_bytes"], "invalid_scope_request", minimum=1)
    if deadline - issued > MAX_DEADLINE_SPAN_MS or maximum > MAX_RESPONSE_BYTES:
        raise ScopeError("invalid_scope_request")
    if now_ms > deadline:
        raise ScopeError("scope_request_expired")
    return row


def create_scope_response(
    resolver: ScopeContext,
    signer: ScopeSigner,
    request: Mapping[str, Any],
    *,
    status: str,
    content: Mapping[str, Any] | None,
    error: str | None,
) -> dict[str, Any]:
    now = _uint(resolver.clock(), "invalid_scope_time")
    validated = validate_scope_request(request, resolver.authority, now_ms=now)
    if status not in {"responded", "refused"} or (status == "responded") != (
        content is not None and error is None
    ):
        raise ScopeError("invalid_scope_response")
    if status == "refused":
        _text(error, "invalid_scope_response", 128)
        if content is not None:
            raise ScopeError("invalid_scope_response")
    core = {
        "schema": RESPONSE_SCHEMA,
        "request_id": validated["request_id"],
        "request_hash": validated["content_hash"],
        "being_ref": resolver.authority.manifest.being_ref,
        "manifest_hash": resolver.authority.manifest.digest,
        "responder": resolver.local_origin,
        "completed_at_ms": now,
        "status": status,
        "content": None if content is None else copy.deepcopy(dict(content)),
        "error": error,
    }
    response = _sign(core, signer, RESPONSE_DOMAIN)
    if len(canonical_bytes(response)) > validated["max_response_bytes"]:
        raise ScopeError("scope_response_too_large")
    return response


def validate_scope_response(
    value: Any,
    request: Mapping[str, Any],
    authority: ScopeAuthority,
    *,
    expected_origin: Mapping[str, Any],
) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ScopeError("invalid_scope_response")
    issued = _uint(value.get("completed_at_ms"), "invalid_scope_response")
    row = _verify_signed(
        value,
        core_fields=RESPONSE_FIELDS,
        domain=RESPONSE_DOMAIN,
        authority=authority,
        at_ms=issued,
    )
    responder = _origin(row["responder"])
    expected = {
        field: expected_origin.get(field)
        for field in ("body_ref", "embodiment_id", "incarnation_id")
    }
    actual = {field: responder[field] for field in expected}
    principal = expected_origin.get("principal_id")
    if (
        row["schema"] != RESPONSE_SCHEMA
        or row["request_id"] != request["request_id"]
        or row["request_hash"] != request["content_hash"]
        or row["being_ref"] != request["being_ref"]
        or row["manifest_hash"] != request["manifest_hash"]
        or actual != expected
        or (principal is not None and responder["principal_id"] != principal)
        or issued > request["deadline_ms"]
    ):
        raise ScopeError("scope_response_binding_mismatch")
    if row["status"] == "responded":
        if not isinstance(row["content"], Mapping) or row["error"] is not None:
            raise ScopeError("invalid_scope_response")
        content = _closed(
            row["content"],
            {
                "being_ref",
                "body",
                "body_capabilities",
                "credential_ref",
                "effective",
                "evaluated_at_ms",
                "heads",
                "incarnation_authorization_ref",
                "manifest_hash",
                "origin",
                "schema",
            },
            "invalid_scope_response",
        )
        if (
            content["schema"] != ME_SCHEMA
            or content["being_ref"] != request["being_ref"]
            or content["manifest_hash"] != request["manifest_hash"]
            or _origin(content["origin"]) != responder
        ):
            raise ScopeError("scope_response_binding_mismatch")
    elif row["status"] == "refused":
        if row["content"] is not None:
            raise ScopeError("invalid_scope_response")
        _text(row["error"], "invalid_scope_response", 128)
    else:
        raise ScopeError("invalid_scope_response")
    if len(canonical_bytes(row)) > request["max_response_bytes"]:
        raise ScopeError("scope_response_too_large")
    return row


class ScopeExchangeStore:
    """Durable exact replay/conflict journal for scope exchanges."""

    def __init__(self, ledger: ScopeLedger) -> None:
        self.ledger = ledger

    @contextmanager
    def _database(self) -> Iterator[sqlite3.Connection]:
        with self.ledger._database() as database:
            yield database

    def initialize(self) -> None:
        self.ledger.initialize()
        with self._database() as database:
            database.executescript(
                """
                CREATE TABLE IF NOT EXISTS scope_requests (
                    direction TEXT NOT NULL CHECK(direction IN ('inbound','outbound')),
                    requester_embodiment_id TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    request_json BLOB NOT NULL,
                    response_json BLOB,
                    PRIMARY KEY(direction, requester_embodiment_id, request_id)
                ) WITHOUT ROWID;
                CREATE TABLE IF NOT EXISTS scope_responses (
                    request_id TEXT NOT NULL,
                    responder_embodiment_id TEXT NOT NULL,
                    response_hash TEXT NOT NULL,
                    response_json BLOB NOT NULL,
                    PRIMARY KEY(request_id, responder_embodiment_id)
                ) WITHOUT ROWID;
                """
            )

    def freeze_request(
        self, request: Mapping[str, Any], *, direction: str
    ) -> Mapping[str, Any] | None:
        if direction not in {"inbound", "outbound"}:
            raise ScopeError("invalid_scope_direction")
        raw = canonical_bytes(request)
        requester = _origin(request["requester"])["embodiment_id"]
        with self._database() as database:
            database.execute(
                "INSERT OR IGNORE INTO scope_requests VALUES(?,?,?,?,?,NULL)",
                (
                    direction,
                    requester,
                    request["request_id"],
                    request["content_hash"],
                    raw,
                ),
            )
            row = database.execute(
                "SELECT request_hash, request_json, response_json FROM scope_requests "
                "WHERE direction=? AND requester_embodiment_id=? AND request_id=?",
                (direction, requester, request["request_id"]),
            ).fetchone()
            if row is None:
                raise ScopeError("scope_store_unavailable", retryable=True)
            if (
                row["request_hash"] != request["content_hash"]
                or bytes(row["request_json"]) != raw
            ):
                raise ScopeError("scope_request_conflict")
            return (
                None
                if row["response_json"] is None
                else cast(Mapping[str, Any], json.loads(bytes(row["response_json"])))
            )

    def cache_inbound_response(
        self, request: Mapping[str, Any], response: Mapping[str, Any]
    ) -> dict[str, Any]:
        raw = canonical_bytes(response)
        requester = _origin(request["requester"])["embodiment_id"]
        with self._database() as database:
            database.execute(
                "UPDATE scope_requests SET response_json=? "
                "WHERE direction='inbound' AND requester_embodiment_id=? "
                "AND request_id=? AND response_json IS NULL",
                (raw, requester, request["request_id"]),
            )
            row = database.execute(
                "SELECT request_hash, response_json FROM scope_requests "
                "WHERE direction='inbound' AND requester_embodiment_id=? "
                "AND request_id=?",
                (requester, request["request_id"]),
            ).fetchone()
            if row is None or row["request_hash"] != request["content_hash"]:
                raise ScopeError("scope_request_not_frozen")
            if row["response_json"] is None:
                raise ScopeError("scope_store_unavailable", retryable=True)
            existing = bytes(row["response_json"])
            if existing != raw:
                raise ScopeError("scope_response_conflict")
            return cast(dict[str, Any], json.loads(existing))

    def record_response(self, response: Mapping[str, Any]) -> dict[str, Any]:
        raw = canonical_bytes(response)
        responder = _origin(response["responder"])["embodiment_id"]
        with self._database() as database:
            database.execute(
                "INSERT OR IGNORE INTO scope_responses VALUES(?,?,?,?)",
                (
                    response["request_id"],
                    responder,
                    response["content_hash"],
                    raw,
                ),
            )
            row = database.execute(
                "SELECT response_hash, response_json FROM scope_responses "
                "WHERE request_id=? AND responder_embodiment_id=?",
                (response["request_id"], responder),
            ).fetchone()
            if row is None:
                raise ScopeError("scope_store_unavailable", retryable=True)
            if (
                row["response_hash"] != response["content_hash"]
                or bytes(row["response_json"]) != raw
            ):
                raise ScopeError("scope_response_conflict")
            return cast(dict[str, Any], json.loads(bytes(row["response_json"])))
