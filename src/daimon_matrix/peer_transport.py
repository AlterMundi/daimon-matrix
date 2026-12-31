"""Root-bound encrypted transport for direct Matrix peer protocol documents.

This is the native successor to the transitional ``tribe-weave/v1`` carrier.
It carries already-typed scope and sync documents without delegating identity,
membership, adoption, or ledger authority to a transport directory.
"""

from __future__ import annotations

import copy
import hashlib
import http.client
import json
import os
import secrets
import sqlite3
import stat
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol, cast
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

from .authority_delivery import (
    CHAIN_CONTENT_TYPE,
    MAX_CHAIN_BYTES,
    AuthorityChainError,
    chain_document,
    receive_chain,
)
from .authority_epochs import RootHistoryAuthority
from .canonical import CanonicalError, b64url, canonical_bytes, unb64url
from .identity import VerificationError, key_id, verify_embodiment_credential
from .native_egress import (
    MandatoryEgressController,
    NativeEgressError,
    OperationBinding,
    native_projection,
)
from .scopes import ScopeExchangeStore, ScopeResolver, serve_scope_request
from .sealed import (
    DeliveryCustody,
    RecipientTarget,
    SealedDeliveryError,
    recipient_descriptor,
)
from .sync import SyncEngine
from .we_messaging import (
    WE_MESSAGE_CONTENT_TYPE,
    WE_RECEIPT_CONTENT_TYPE,
    WeConversation,
    WeLaneError,
    open_we_conversation_for_projection,
    we_recipient_targets,
)
from .weave import EventSigner, RootAuthority, WeaveProtocolError

SCHEMA: Final = "dm.peer-envelope/v1"
PROFILE: Final = "HPKE-X25519-HKDF-SHA256-CHACHA20POLY1305+ED25519+JCS/v1"
SIGNATURE_DOMAIN: Final = b"daimon/peer-envelope/signature/v1\x00"
PAYLOAD_AAD_DOMAIN: Final = b"daimon/peer-envelope/payload-aad/v1\x00"
CEK_WRAP_DOMAIN: Final = b"daimon/peer-envelope/cek-wrap/v1\x00"
MAX_ENVELOPE_BYTES: Final = 3 * 1024 * 1024
MAX_PAYLOAD_BYTES: Final = 2 * 1024 * 1024
MAX_TTL_MS: Final = 60_000
# Client statuses that ask for the same request later rather than refusing
# it: a timeout, a too-early retry and a rate limit. Every other 4xx is a
# definite rejection of these exact bytes.
_RETRYABLE_CLIENT_STATUS: Final = frozenset({408, 425, 429})
SCOPE_REQUEST: Final = "application/vnd.daimon.scope-request+json"
SCOPE_RESPONSE: Final = "application/vnd.daimon.scope-response+json"
SYNC_REQUEST: Final = "application/vnd.daimon.sync-request+json"
SYNC_DELTA: Final = "application/vnd.daimon.sync-delta+json"
CONTENT_TYPES: Final = frozenset(
    {
        SCOPE_REQUEST,
        SCOPE_RESPONSE,
        SYNC_REQUEST,
        SYNC_DELTA,
        WE_MESSAGE_CONTENT_TYPE,
        WE_RECEIPT_CONTENT_TYPE,
    }
)
# One egress path and one journal stage per carried kind, looked up exactly. The
# carrier never infers them from a substring of a content type, so a new lane has
# to name itself here rather than falling through to somebody else's path.
REQUEST_EGRESS: Final = {
    SCOPE_REQUEST: ("peer-scope-request", "scope"),
    SYNC_REQUEST: ("peer-sync-request", "sync"),
    WE_MESSAGE_CONTENT_TYPE: ("peer-converse-request", "converse"),
}
RESPONSE_EGRESS: Final = {
    SCOPE_RESPONSE: ("peer-scope-response", "scope"),
    SYNC_DELTA: ("peer-sync-response", "sync"),
    WE_RECEIPT_CONTENT_TYPE: ("peer-converse-response", "converse"),
}
REQUEST_CONTENT_TYPES: Final = frozenset(REQUEST_EGRESS)
RESPONSE_CONTENT_TYPES: Final = frozenset(RESPONSE_EGRESS)
_SUITE: Final = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305)


def _conversation_projection(
    native: bytes,
    *,
    controller: MandatoryEgressController,
    payload: Mapping[str, Any],
    authority: RootAuthority,
    local_target: RecipientTarget,
    custody: PeerCustody,
    at_ms: int,
    operation_id: str,
    sender: str,
    recipient: str,
    thread_id: str,
    stage: str,
    mirror_recipient: str | None = None,
    private_receipt: bool = False,
    outgoing_origin: Mapping[str, Any] | None = None,
) -> Mapping[str, Any]:
    projection = native_projection(
        operation_id=operation_id,
        native=native,
        sender=sender,
        recipient=recipient,
        thread_id=thread_id,
        kind="authorization-control",
        stage=stage,
    )
    if (
        stage != "converse"
        or not controller.mirror_sibling_conversations
        or private_receipt
    ):
        return projection
    # Reuse the sealed lane's complete authority/evidence/carrier checks. The
    # private unwrap operation is shared; no signing operation is used here.
    opened = open_we_conversation_for_projection(
        payload,
        authority=authority,
        local_credential_id=local_target.credential_id,
        custody=cast(DeliveryCustody, custody),
        at_ms=at_ms,
    )
    message = opened["message"]
    body = message["payload"]["body"]
    if outgoing_origin is not None:
        if message["origin"] != outgoing_origin:
            raise PeerTransportError()
        origin = message["origin"]["embodiment_id"]
        addressees = body["addressee"]
        if controller.mixed_private_sibling_audience(origin, addressees):
            raise PeerTransportError()
        private = controller.private_sibling_addressee(origin, addressees)
        if private is not None:
            audience = opened["audience"]
            if [row["recipient_id"] for row in audience] != [
                private
            ] or we_recipient_targets(authority, audience)[
                0
            ].credential_id != mirror_recipient:
                # Bind both the encrypted audience and the outer peer before
                # any new human projection. A shared legacy seal must not gain
                # a fresh base publication for a new carrier.
                raise PeerTransportError()
    projection.update(
        event_id=message["event_id"],
        sender=message["being_ref"] + "/" + message["origin"]["embodiment_id"],
        recipients=[mirror_recipient or recipient],
        thread_id=message["payload"]["intent"]["thread_id"],
        kind="message",
        content={"text": body["text"]},
    )
    return projection


class PeerTransportError(ValueError):
    """One stable fail-closed error for all externally controlled failures."""

    def __init__(self) -> None:
        super().__init__("peer_transport_rejected")


class PeerTransportBusy(PeerTransportError):
    """An exact request is still owned by another unexpired worker."""


class PeerTransportConflict(PeerTransportError):
    """An immutable request identifier was reused for different bytes."""


class PeerTransportAmbiguous(PeerTransportError):
    """The remote effect may have completed before the response was lost."""


class PeerAuthoritySuperseded(PeerTransportError):
    """The caller proved that it is or was a body, under an earlier manifest."""

    def __init__(self, chain: bytes) -> None:
        super().__init__()
        self.chain = chain


class PeerAuthorityOutcome(PeerTransportError):
    """What this body learned about itself from a chain that a sibling returned."""

    def __init__(self, code: str) -> None:
        super().__init__()
        self.code = code


class PeerCustody(Protocol):
    def sign(self, key_id_value: str, preimage: bytes) -> bytes: ...

    def unwrap(self, key_id_value: str, combined: bytes, info: bytes) -> bytes: ...


@dataclass(frozen=True)
class OpenedPeerPayload:
    envelope_id: str
    correlation_id: str
    reply_to: str | None
    content_type: str
    issued_at_ms: int
    expires_at_ms: int
    sender: Mapping[str, str]
    recipient: Mapping[str, str]
    payload: Mapping[str, Any]


@dataclass(frozen=True)
class PeerClaim:
    envelope_id: str
    request_sha256: str
    claim_id: str | None
    response: bytes | None


@dataclass(frozen=True)
class PeerEgressSpec:
    controller: MandatoryEgressController
    catalog_id: str
    path_id: str
    deadline_ms: int
    authority_head: str
    projection: Callable[[bytes], Mapping[str, Any]]
    target_credential_id: str = ""
    target_embodiment_id: str = ""
    endpoint_identity: str = ""
    sibling_embodiments: tuple[str, str] | None = None


@dataclass(frozen=True)
class PeerCarrier:
    logical_request_id: str
    generation: int
    envelope_id: str
    egress_operation_id: str
    request: bytes
    deadline_ms: int


Clock = Callable[[], int]
PeerHandler = Callable[[Mapping[str, Any]], Mapping[str, Any]]
RoundTrip = Callable[[bytes], bytes]
TargetResolver = Callable[[str], RecipientTarget]
AuthorityReceiver = Callable[[bytes], str]
RoundTripFactory = Callable[[str, float], RoundTrip]
_RESPONSE_NAMESPACE: Final = uuid.UUID("58ada7dc-a3d3-4019-8979-bd8712b59965")
_REQUEST_NAMESPACE: Final = uuid.UUID("34013d25-dd27-4a45-9cad-78a09bf661dc")


class KeystorePeerCustody:
    """Purpose-separated keys loaded once from an authenticated DM-021 store.

    Runtime password descriptors are deliberately one-shot.  The hosted loader
    opens the encrypted store once, verifies its rollback/control bindings, and
    gives this object only the exact key material needed by the peer profile.
    """

    def __init__(
        self,
        *,
        secrets: Mapping[str, bytes],
        signing_slots: Mapping[str, str],
        encryption_slots: Mapping[str, str],
    ) -> None:
        signing = dict(signing_slots)
        encryption = dict(encryption_slots)
        if any(
            not slot.startswith(("peer.signing.v1:", "runtime.signing.v1:"))
            for slot in signing.values()
        ) or any(
            not slot.startswith("peer.encryption.v1:") for slot in encryption.values()
        ):
            raise PeerTransportError()
        self._signing_secrets = self._resolve_secrets(secrets, signing)
        self._encryption_secrets = self._resolve_secrets(secrets, encryption)
        if any(
            key_id(
                "Ed25519",
                Ed25519PrivateKey.from_private_bytes(seed)
                .public_key()
                .public_bytes_raw(),
            )
            != key_id_value
            for key_id_value, seed in self._signing_secrets.items()
        ) or any(
            key_id(
                "X25519",
                X25519PrivateKey.from_private_bytes(seed)
                .public_key()
                .public_bytes_raw(),
            )
            != key_id_value
            for key_id_value, seed in self._encryption_secrets.items()
        ):
            raise PeerTransportError()

    @staticmethod
    def _resolve_secrets(
        secrets_map: Mapping[str, bytes], slots: Mapping[str, str]
    ) -> dict[str, bytes]:
        result: dict[str, bytes] = {}
        for key_id_value, slot in slots.items():
            value = secrets_map.get(slot)
            if not isinstance(value, bytes) or len(value) != 32:
                raise PeerTransportError()
            result[key_id_value] = bytes(value)
        return result

    def sign(self, key_id_value: str, preimage: bytes) -> bytes:
        seed = self._signing_secrets.get(key_id_value)
        if seed is None:
            raise PeerTransportError()
        private = Ed25519PrivateKey.from_private_bytes(seed)
        if key_id("Ed25519", private.public_key().public_bytes_raw()) != key_id_value:
            raise PeerTransportError()
        return private.sign(preimage)

    def unwrap(self, key_id_value: str, combined: bytes, info: bytes) -> bytes:
        seed = self._encryption_secrets.get(key_id_value)
        if seed is None:
            raise PeerTransportError()
        private = X25519PrivateKey.from_private_bytes(seed)
        if key_id("X25519", private.public_key().public_bytes_raw()) != key_id_value:
            raise PeerTransportError()
        try:
            return _SUITE.decrypt(combined, private, info=info)
        except (InvalidTag, ValueError) as exception:
            raise PeerTransportError() from exception


def _safe_database_path(path: Path) -> Path:
    resolved = Path(os.path.abspath(path))
    parent = resolved.parent
    try:
        parent_info = parent.lstat()
    except FileNotFoundError as exception:
        raise PeerTransportError() from exception
    if (
        stat.S_ISLNK(parent_info.st_mode)
        or not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != os.geteuid()
        or stat.S_IMODE(parent_info.st_mode) & 0o077
    ):
        raise PeerTransportError()
    ancestor = parent
    while ancestor != ancestor.parent:
        if ancestor.is_symlink():
            raise PeerTransportError()
        ancestor = ancestor.parent
    try:
        info = resolved.lstat()
    except FileNotFoundError:
        descriptor = os.open(
            resolved,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        os.close(descriptor)
        return resolved
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise PeerTransportError()
    return resolved


class PeerExchangeStore:
    """Durable request ownership and byte-exact response replay."""

    def __init__(self, path: Path, *, clock: Clock) -> None:
        self.path = _safe_database_path(path)
        self.clock = clock
        with self._database() as database:
            database.execute(
                "CREATE TABLE IF NOT EXISTS peer_exchanges ("
                "envelope_id TEXT PRIMARY KEY, request_sha256 TEXT NOT NULL, "
                "state TEXT NOT NULL CHECK(state IN ('processing','responded')), "
                "claim_id TEXT, lease_until_ms INTEGER, response BLOB, "
                "response_sha256 TEXT, egress_path_id TEXT)"
            )
            database.execute(
                "CREATE TABLE IF NOT EXISTS peer_exchange_effects ("
                "correlation_id TEXT PRIMARY KEY, content_type TEXT NOT NULL, "
                "request_payload_sha256 TEXT NOT NULL, response_payload BLOB NOT NULL, "
                "response_payload_sha256 TEXT NOT NULL)"
            )

    @contextmanager
    def _database(self) -> Iterator[sqlite3.Connection]:
        _safe_database_path(self.path)
        database: sqlite3.Connection | None = None
        try:
            database = sqlite3.connect(self.path, isolation_level=None, timeout=30)
            database.row_factory = sqlite3.Row
            mode = database.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            database.execute("PRAGMA synchronous=FULL")
            if (
                str(mode).lower() != "delete"
                or database.execute("PRAGMA synchronous").fetchone()[0] != 2
            ):
                raise PeerTransportError()
            yield database
        except sqlite3.Error as exception:
            raise PeerTransportError() from exception
        finally:
            if database is not None:
                database.close()

    def begin(
        self,
        envelope_id: str,
        request_sha256: str,
        *,
        lease_ms: int = 30_000,
    ) -> PeerClaim:
        envelope_id = _uuid(envelope_id)
        if (
            len(request_sha256) != 64
            or any(character not in "0123456789abcdef" for character in request_sha256)
            or not 1 <= lease_ms <= 60_000
        ):
            raise PeerTransportError()
        now = _uint(self.clock())
        if now > 2**53 - 1 - lease_ms:
            raise PeerTransportError()
        claim_id = str(uuid.uuid4())
        with self._database() as database:
            database.execute("BEGIN IMMEDIATE")
            row = database.execute(
                "SELECT * FROM peer_exchanges WHERE envelope_id=?", (envelope_id,)
            ).fetchone()
            if row is None:
                database.execute(
                    "INSERT INTO peer_exchanges "
                    "VALUES(?,?, 'processing', ?, ?, NULL, NULL, NULL)",
                    (envelope_id, request_sha256, claim_id, now + lease_ms),
                )
                database.commit()
                return PeerClaim(envelope_id, request_sha256, claim_id, None)
            if row["request_sha256"] != request_sha256:
                database.rollback()
                raise PeerTransportConflict()
            if row["state"] == "responded":
                stored_response = row["response"]
                stored_digest = row["response_sha256"]
                if not isinstance(stored_response, bytes) or not isinstance(
                    stored_digest, str
                ):
                    database.rollback()
                    raise PeerTransportError()
                response = bytes(stored_response)
                if hashlib.sha256(response).hexdigest() != stored_digest:
                    database.rollback()
                    raise PeerTransportError()
                database.commit()
                return PeerClaim(envelope_id, request_sha256, None, response)
            lease_until = row["lease_until_ms"]
            if (
                row["state"] != "processing"
                or not isinstance(row["claim_id"], str)
                or not isinstance(lease_until, int)
            ):
                database.rollback()
                raise PeerTransportError()
            if lease_until > now:
                database.rollback()
                raise PeerTransportBusy()
            database.execute(
                "UPDATE peer_exchanges SET claim_id=?, lease_until_ms=? "
                "WHERE envelope_id=?",
                (claim_id, now + lease_ms, envelope_id),
            )
            database.commit()
            return PeerClaim(envelope_id, request_sha256, claim_id, None)

    def finish(
        self,
        claim: PeerClaim,
        response: bytes,
        *,
        egress: PeerEgressSpec | None = None,
        logical_request: tuple[str, str, str, bytes] | None = None,
    ) -> bytes:
        if claim.claim_id is None or claim.response is not None:
            raise PeerTransportError()
        if not response or len(response) > MAX_ENVELOPE_BYTES:
            raise PeerTransportError()
        digest = hashlib.sha256(response).hexdigest()
        now = _uint(self.clock())
        with self._database() as database:
            database.execute("BEGIN IMMEDIATE")
            row = database.execute(
                "SELECT * FROM peer_exchanges WHERE envelope_id=?",
                (claim.envelope_id,),
            ).fetchone()
            if (
                row is None
                or row["request_sha256"] != claim.request_sha256
                or row["state"] != "processing"
                or row["claim_id"] != claim.claim_id
                or not isinstance(row["lease_until_ms"], int)
                or row["lease_until_ms"] <= now
            ):
                database.rollback()
                raise PeerTransportConflict()
            egress_path_id = None if egress is None else egress.path_id
            database.execute(
                "UPDATE peer_exchanges SET state='responded', claim_id=NULL, "
                "lease_until_ms=NULL, response=?, response_sha256=?, "
                "egress_path_id=? WHERE envelope_id=?",
                (response, digest, egress_path_id, claim.envelope_id),
            )
            if egress is not None:
                egress.controller.admit_in_transaction(
                    database,
                    catalog_id=egress.catalog_id,
                    path_id=egress.path_id,
                    operation_id=claim.envelope_id,
                    locator=claim.envelope_id,
                    native_bytes=response,
                    projection=egress.projection(response),
                    deadline_ms=egress.deadline_ms,
                    authority_head=egress.authority_head,
                    sibling_embodiments=egress.sibling_embodiments,
                )
            if logical_request is not None:
                (
                    correlation_id,
                    content_type,
                    request_payload_sha256,
                    response_payload,
                ) = logical_request
                response_payload_sha256 = hashlib.sha256(response_payload).hexdigest()
                existing = database.execute(
                    "SELECT * FROM peer_exchange_effects WHERE correlation_id=?",
                    (correlation_id,),
                ).fetchone()
                if existing is None:
                    database.execute(
                        "INSERT INTO peer_exchange_effects VALUES (?,?,?,?,?)",
                        (
                            correlation_id,
                            content_type,
                            request_payload_sha256,
                            response_payload,
                            response_payload_sha256,
                        ),
                    )
                elif (
                    existing["content_type"] != content_type
                    or existing["request_payload_sha256"] != request_payload_sha256
                    or bytes(existing["response_payload"]) != response_payload
                    or existing["response_payload_sha256"] != response_payload_sha256
                ):
                    database.rollback()
                    raise PeerTransportConflict()
            database.commit()
        return bytes(response)

    def logical_response(
        self, correlation_id: str, content_type: str, request_payload_sha256: str
    ) -> Mapping[str, Any] | None:
        with self._database() as database:
            row = database.execute(
                "SELECT * FROM peer_exchange_effects WHERE correlation_id=?",
                (_uuid(correlation_id),),
            ).fetchone()
        if row is None:
            return None
        raw = bytes(row["response_payload"])
        if (
            row["content_type"] != content_type
            or row["request_payload_sha256"] != request_payload_sha256
            or hashlib.sha256(raw).hexdigest() != row["response_payload_sha256"]
        ):
            raise PeerTransportConflict()
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise PeerTransportError() from None
        if not isinstance(value, Mapping) or canonical_bytes(value) != raw:
            raise PeerTransportError()
        return copy.deepcopy(dict(value))

    def resolve(self, envelope_id: str) -> bytes:
        with self._database() as database:
            row = database.execute(
                "SELECT response, response_sha256 FROM peer_exchanges "
                "WHERE envelope_id=? AND state='responded'",
                (envelope_id,),
            ).fetchone()
        if row is None or not isinstance(row[0], bytes):
            raise PeerTransportError()
        response = bytes(row[0])
        if hashlib.sha256(response).hexdigest() != row[1]:
            raise PeerTransportError()
        return response

    def abort(self, claim: PeerClaim) -> None:
        if claim.claim_id is None:
            return
        with self._database() as database:
            database.execute("BEGIN IMMEDIATE")
            database.execute(
                "DELETE FROM peer_exchanges WHERE envelope_id=? "
                "AND state='processing' AND claim_id=?",
                (claim.envelope_id, claim.claim_id),
            )
            database.commit()


class PeerOutbox:
    """Durably bind one logical peer call to one immutable encrypted request."""

    def __init__(self, path: Path) -> None:
        self.path = _safe_database_path(path)
        self._egress: MandatoryEgressController | None = None
        self._egress_catalog_id: str | None = None
        self._egress_authorize: Callable[[OperationBinding], bool] | None = None
        with self._database() as database:
            database.execute(
                "CREATE TABLE IF NOT EXISTS peer_outbox ("
                "request_id TEXT PRIMARY KEY, plan_sha256 TEXT NOT NULL, "
                "request BLOB NOT NULL, request_sha256 TEXT NOT NULL)"
            )
            database.execute(
                "CREATE TABLE IF NOT EXISTS peer_outbox_carriers ("
                "logical_request_id TEXT NOT NULL, generation INTEGER NOT NULL, "
                "envelope_id TEXT NOT NULL UNIQUE, "
                "egress_operation_id TEXT NOT NULL UNIQUE, "
                "request BLOB NOT NULL, request_sha256 TEXT NOT NULL, "
                "deadline_ms INTEGER NOT NULL, target_credential_id TEXT NOT NULL, "
                "target_embodiment_id TEXT NOT NULL, endpoint_identity TEXT NOT NULL, "
                "endpoint_sha256 TEXT NOT NULL, authority_head TEXT NOT NULL, "
                "egress_path_id TEXT NOT NULL, "
                "PRIMARY KEY(logical_request_id, generation))"
            )

    def bind_egress(
        self,
        controller: MandatoryEgressController,
        *,
        catalog_id: str,
        authorize: Callable[[OperationBinding], bool],
    ) -> None:
        """Register during composition; post-close clients reuse this binding."""

        if self._egress is None:
            self._egress = controller
            self._egress_catalog_id = catalog_id
            self._egress_authorize = authorize
            controller.register_catalog(
                catalog_id=catalog_id,
                path=self.path,
                resolve=lambda locator: self.resolve(locator),
                authorize=self._authorize_bound_egress,
            )
            controller.register_path("peer-scope-request", catalog_id)
            controller.register_path("peer-sync-request", catalog_id)
            controller.register_path("peer-converse-request", catalog_id)
            return
        if self._egress is not controller or self._egress_catalog_id != catalog_id:
            raise PeerTransportError()
        self._egress_authorize = authorize

    def _authorize_bound_egress(self, binding: OperationBinding) -> bool:
        authorize = self._egress_authorize
        return authorize is not None and authorize(binding) is True

    def require_egress(
        self, controller: MandatoryEgressController, catalog_id: str
    ) -> None:
        if self._egress is not controller or self._egress_catalog_id != catalog_id:
            raise PeerTransportError()

    @contextmanager
    def _database(self) -> Iterator[sqlite3.Connection]:
        _safe_database_path(self.path)
        database: sqlite3.Connection | None = None
        try:
            database = sqlite3.connect(self.path, isolation_level=None, timeout=30)
            database.row_factory = sqlite3.Row
            mode = database.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            database.execute("PRAGMA synchronous=FULL")
            if (
                str(mode).lower() != "delete"
                or database.execute("PRAGMA synchronous").fetchone()[0] != 2
            ):
                raise PeerTransportError()
            yield database
        except sqlite3.Error as exception:
            raise PeerTransportError() from exception
        finally:
            if database is not None:
                database.close()

    def get_or_create(
        self,
        request_id: str,
        plan_sha256: str,
        factory: Callable[[], bytes],
        *,
        compatible_plan_sha256: Callable[[bytes], str] | None = None,
        egress: PeerEgressSpec | None = None,
    ) -> bytes:
        request_id = _uuid(request_id)
        if len(plan_sha256) != 64 or any(
            character not in "0123456789abcdef" for character in plan_sha256
        ):
            raise PeerTransportError()
        with self._database() as database:
            database.execute("BEGIN IMMEDIATE")
            row = database.execute(
                "SELECT * FROM peer_outbox WHERE request_id=?",
                (request_id,),
            ).fetchone()
            if row is not None:
                stored_request = row["request"]
                stored_digest = row["request_sha256"]
                if not isinstance(stored_request, bytes) or not isinstance(
                    stored_digest, str
                ):
                    database.rollback()
                    raise PeerTransportError()
                request = bytes(stored_request)
                if hashlib.sha256(request).hexdigest() != stored_digest:
                    database.rollback()
                    raise PeerTransportError()
                if row["plan_sha256"] != plan_sha256:
                    try:
                        compatible = (
                            compatible_plan_sha256 is not None
                            and compatible_plan_sha256(request) == row["plan_sha256"]
                        )
                    except Exception:
                        database.rollback()
                        raise
                    if not compatible:
                        database.rollback()
                        raise PeerTransportConflict()
                if egress is not None:
                    self._admit_egress(database, request_id, request, egress)
                database.commit()
                return request
            request = factory()
            if not request or len(request) > MAX_ENVELOPE_BYTES:
                database.rollback()
                raise PeerTransportError()
            database.execute(
                "INSERT INTO peer_outbox VALUES(?,?,?,?)",
                (
                    request_id,
                    plan_sha256,
                    request,
                    hashlib.sha256(request).hexdigest(),
                ),
            )
            if egress is not None:
                self._admit_egress(database, request_id, request, egress)
            database.commit()
            return bytes(request)

    def resolve(self, request_id: str) -> bytes:
        with self._database() as database:
            row = database.execute(
                "SELECT request, request_sha256 FROM peer_outbox_carriers "
                "WHERE egress_operation_id=?",
                (request_id,),
            ).fetchone()
        if row is None:
            raise PeerTransportError()
        request = bytes(row[0])
        if hashlib.sha256(request).hexdigest() != row[1]:
            raise PeerTransportError()
        return request

    def carrier_binding(self, locator: str) -> Mapping[str, Any]:
        with self._database() as database:
            row = database.execute(
                "SELECT * FROM peer_outbox_carriers WHERE egress_operation_id=?",
                (locator,),
            ).fetchone()
        if row is None:
            raise PeerTransportError()
        return dict(row)

    def get_or_create_carrier(
        self,
        request_id: str,
        plan_sha256: str,
        factory: Callable[[int, str], bytes],
        *,
        now_ms: int,
        compatible_plan_sha256: Callable[[bytes], str] | None,
        egress: PeerEgressSpec,
    ) -> PeerCarrier:
        request_id = _uuid(request_id)
        _uint(now_ms)
        if len(plan_sha256) != 64 or any(
            character not in "0123456789abcdef" for character in plan_sha256
        ):
            raise PeerTransportError()
        endpoint_sha256 = hashlib.sha256(egress.endpoint_identity.encode()).hexdigest()
        with self._database() as database:
            database.execute("BEGIN IMMEDIATE")
            logical = database.execute(
                "SELECT * FROM peer_outbox WHERE request_id=?", (request_id,)
            ).fetchone()
            carriers = database.execute(
                "SELECT * FROM peer_outbox_carriers WHERE logical_request_id=? "
                "ORDER BY generation",
                (request_id,),
            ).fetchall()
            if logical is not None:
                stored = bytes(logical["request"])
                if hashlib.sha256(stored).hexdigest() != logical["request_sha256"]:
                    database.rollback()
                    raise PeerTransportError()
                if logical["plan_sha256"] != plan_sha256:
                    try:
                        compatible = (
                            compatible_plan_sha256 is not None
                            and compatible_plan_sha256(stored) == logical["plan_sha256"]
                        )
                    except Exception:
                        database.rollback()
                        raise
                    if not compatible:
                        database.rollback()
                        raise PeerTransportConflict()
            latest = carriers[-1] if carriers else None
            if latest is not None and now_ms < int(latest["deadline_ms"]):
                if (
                    latest["target_credential_id"] != egress.target_credential_id
                    or latest["target_embodiment_id"] != egress.target_embodiment_id
                    or latest["endpoint_identity"] != egress.endpoint_identity
                    or latest["endpoint_sha256"] != endpoint_sha256
                    or latest["authority_head"] != egress.authority_head
                    or latest["egress_path_id"] != egress.path_id
                ):
                    database.rollback()
                    raise PeerTransportConflict()
                database.commit()
                return self._carrier_from_row(latest)
            if (
                latest is not None
                and egress.sibling_embodiments is not None
                and egress.controller.selects_private_sibling(
                    egress.path_id, egress.sibling_embodiments
                )
            ):
                # The private lane retains its single admitted carrier. A new
                # carrier would give the same signed speech a new human publication.
                raise PeerTransportConflict()
            generation = 1 if latest is None else int(latest["generation"]) + 1
            envelope_id = (
                request_id
                if generation == 1
                else str(
                    uuid.uuid5(
                        _REQUEST_NAMESPACE,
                        f"{request_id}:carrier-generation:{generation}",
                    )
                )
            )
            request = factory(generation, envelope_id)
            if not request or len(request) > MAX_ENVELOPE_BYTES:
                database.rollback()
                raise PeerTransportError()
            request_sha256 = hashlib.sha256(request).hexdigest()
            egress_operation_id = f"{request_id}:g{generation}"
            if logical is None:
                database.execute(
                    "INSERT INTO peer_outbox VALUES(?,?,?,?)",
                    (request_id, plan_sha256, request, request_sha256),
                )
            database.execute(
                "INSERT INTO peer_outbox_carriers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    request_id,
                    generation,
                    envelope_id,
                    egress_operation_id,
                    request,
                    request_sha256,
                    egress.deadline_ms,
                    egress.target_credential_id,
                    egress.target_embodiment_id,
                    egress.endpoint_identity,
                    endpoint_sha256,
                    egress.authority_head,
                    egress.path_id,
                ),
            )
            self._admit_egress(database, egress_operation_id, request, egress)
            database.commit()
            row = database.execute(
                "SELECT * FROM peer_outbox_carriers WHERE egress_operation_id=?",
                (egress_operation_id,),
            ).fetchone()
            if row is None:
                raise PeerTransportError()
            return self._carrier_from_row(row)

    @staticmethod
    def _carrier_from_row(row: sqlite3.Row) -> PeerCarrier:
        request = bytes(row["request"])
        if hashlib.sha256(request).hexdigest() != row["request_sha256"]:
            raise PeerTransportError()
        return PeerCarrier(
            logical_request_id=str(row["logical_request_id"]),
            generation=int(row["generation"]),
            envelope_id=str(row["envelope_id"]),
            egress_operation_id=str(row["egress_operation_id"]),
            request=request,
            deadline_ms=int(row["deadline_ms"]),
        )

    @staticmethod
    def _admit_egress(
        database: sqlite3.Connection,
        request_id: str,
        request: bytes,
        spec: PeerEgressSpec,
    ) -> None:
        spec.controller.admit_in_transaction(
            database,
            catalog_id=spec.catalog_id,
            path_id=spec.path_id,
            operation_id=request_id,
            locator=request_id,
            native_bytes=request,
            projection=spec.projection(request),
            deadline_ms=spec.deadline_ms,
            authority_head=spec.authority_head,
            sibling_embodiments=spec.sibling_embodiments,
        )


def _closed(value: Any, fields: set[str]) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise PeerTransportError()
    return value


def _text(value: Any, maximum: int = 256) -> str:
    if not isinstance(value, str) or not 1 <= len(value.encode("utf-8")) <= maximum:
        raise PeerTransportError()
    return value


def _uint(value: Any) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value <= 2**53 - 1
    ):
        raise PeerTransportError()
    return value


def _uuid(value: Any) -> str:
    text = _text(value, 36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exception:
        raise PeerTransportError() from exception
    if str(parsed) != text or parsed.variant != uuid.RFC_4122:
        raise PeerTransportError()
    return text


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PeerTransportError()
        result[key] = value
    return result


def _parse(raw: bytes) -> Mapping[str, Any]:
    if not raw or len(raw) > MAX_ENVELOPE_BYTES:
        raise PeerTransportError()
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object)
        if not isinstance(value, Mapping) or canonical_bytes(value) != raw:
            raise PeerTransportError()
        return value
    except (CanonicalError, UnicodeDecodeError, json.JSONDecodeError) as exception:
        raise PeerTransportError() from exception


def _origin_descriptor(
    authority: RootAuthority, origin: Mapping[str, Any], *, at_ms: int
) -> dict[str, str]:
    try:
        member = authority.validate_origin(origin, require_active=True)
        credential = authority.credentials[member["embodiment_credential_id"]]
        body = verify_embodiment_credential(credential, authority.state, at_ms=at_ms)
        principals = {row["principal_id"] for row in body["transport_principals"]}
        principal = _text(origin["principal_id"], 128)
        if (
            principal not in principals
            or "dm.we" not in body["purposes"]
            or body["embodiment_id"] != origin["embodiment_id"]
        ):
            raise PeerTransportError()
        return {
            "being_ref": authority.manifest.being_ref,
            "body_ref": _text(origin["body_ref"]),
            "credential_id": credential["artifact_id"],
            "embodiment_id": _text(origin["embodiment_id"]),
            "incarnation_id": _text(origin["incarnation_id"]),
            "principal_id": principal,
            "signing_kid": body["signing_key"]["key_id"],
        }
    except (KeyError, VerificationError, WeaveProtocolError) as exception:
        raise PeerTransportError() from exception


def _sender(value: Any) -> Mapping[str, str]:
    row = _closed(
        value,
        {
            "being_ref",
            "body_ref",
            "credential_id",
            "embodiment_id",
            "incarnation_id",
            "principal_id",
            "signing_kid",
        },
    )
    return cast(dict[str, str], {key: _text(item) for key, item in row.items()})


def _recipient(value: Any) -> Mapping[str, str]:
    row = _closed(
        value,
        {"being_ref", "credential_id", "embodiment_id", "encryption_kid"},
    )
    return cast(dict[str, str], {key: _text(item) for key, item in row.items()})


def _protected(value: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: copy.deepcopy(item)
        for key, item in value.items()
        if key not in {"payload", "signature", "wrapped_cek"}
    }


def _info(protected: Mapping[str, Any], recipient: Mapping[str, Any]) -> bytes:
    return CEK_WRAP_DOMAIN + canonical_bytes(
        {"protected": protected, "recipient": recipient}
    )


def seal_peer_payload(
    payload: Mapping[str, Any],
    *,
    content_type: str,
    sender_authority: RootAuthority,
    sender_origin: Mapping[str, Any],
    recipient_target: RecipientTarget,
    custody: PeerCustody,
    issued_at_ms: int,
    expires_at_ms: int,
    correlation_id: str,
    envelope_id: str | None = None,
    reply_to: str | None = None,
) -> bytes:
    """Encrypt and sign one canonical typed document to one exact embodiment."""

    try:
        issued = _uint(issued_at_ms)
        expires = _uint(expires_at_ms)
        if expires <= issued or expires - issued > MAX_TTL_MS:
            raise PeerTransportError()
        if content_type not in CONTENT_TYPES:
            raise PeerTransportError()
        correlation = _uuid(correlation_id)
        envelope = _uuid(envelope_id or str(uuid.uuid4()))
        parent = None if reply_to is None else _uuid(reply_to)
        plaintext = canonical_bytes(payload)
        if not plaintext or len(plaintext) > MAX_PAYLOAD_BYTES:
            raise PeerTransportError()
        sender = _origin_descriptor(sender_authority, sender_origin, at_ms=issued)
        if (
            recipient_target.authority.manifest.digest
            != sender_authority.manifest.digest
            or recipient_target.authority.state.being_ref
            != sender_authority.state.being_ref
        ):
            raise PeerTransportError()
        recipient = recipient_descriptor(recipient_target, at_ms=issued)
        base: dict[str, Any] = {
            "schema": SCHEMA,
            "profile": PROFILE,
            "envelope_id": envelope,
            "correlation_id": correlation,
            "reply_to": parent,
            "content_type": content_type,
            "issued_at_ms": issued,
            "expires_at_ms": expires,
            "being_ref": sender_authority.state.being_ref,
            "manifest_hash": sender_authority.manifest.digest,
            "sender": sender,
            "recipient": recipient,
        }
        protected = _protected(base)
        cek = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        ciphertext = ChaCha20Poly1305(cek).encrypt(
            nonce, plaintext, PAYLOAD_AAD_DOMAIN + canonical_bytes(protected)
        )
        # Key IDs are content addresses, not public keys. Resolve the exact
        # credential again rather than treating an identifier as key material.
        credential = recipient_target.authority.credentials[
            recipient_target.credential_id
        ]
        body = verify_embodiment_credential(
            credential, recipient_target.authority.state, at_ms=issued
        )
        recipient_public = X25519PublicKey.from_public_bytes(
            unb64url(body["encryption_key"]["public"], length=32)
        )
        combined = _SUITE.encrypt(
            cek, recipient_public, info=_info(protected, recipient)
        )
        if len(combined) != 80:
            raise PeerTransportError()
        unsigned = {
            **base,
            "wrapped_cek": {
                "enc": b64url(combined[:32]),
                "ciphertext": b64url(combined[32:]),
            },
            "payload": {"nonce": b64url(nonce), "ciphertext": b64url(ciphertext)},
        }
        signature = custody.sign(
            sender["signing_kid"], SIGNATURE_DOMAIN + canonical_bytes(unsigned)
        )
        result = canonical_bytes(
            {
                **unsigned,
                "signature": {
                    "alg": "Ed25519",
                    "kid": sender["signing_kid"],
                    "role": "peer-transport",
                    "value": b64url(signature),
                },
            }
        )
        if len(result) > MAX_ENVELOPE_BYTES:
            raise PeerTransportError()
        return result
    except PeerTransportError:
        raise
    except (
        CanonicalError,
        KeyError,
        OSError,
        TypeError,
        ValueError,
        VerificationError,
    ) as exception:
        raise PeerTransportError() from exception


def _verify_envelope_signature(
    value: Mapping[str, Any],
    authority: RootAuthority,
    sender: Mapping[str, str],
    *,
    at_ms: int,
) -> None:
    signature = _closed(value["signature"], {"alg", "kid", "role", "value"})
    if (
        signature["alg"] != "Ed25519"
        or signature["kid"] != sender["signing_kid"]
        or signature["role"] != "peer-transport"
    ):
        raise PeerTransportError()
    unsigned = {
        key: copy.deepcopy(item) for key, item in value.items() if key != "signature"
    }
    sender_credential = authority.credentials[sender["credential_id"]]
    sender_body = verify_embodiment_credential(
        sender_credential, authority.state, at_ms=at_ms
    )
    Ed25519PublicKey.from_public_bytes(
        unb64url(sender_body["signing_key"]["public"], length=32)
    ).verify(
        unb64url(cast(str, signature["value"]), length=64),
        SIGNATURE_DOMAIN + canonical_bytes(unsigned),
    )


_ENVELOPE_FIELDS: Final = frozenset(
    {
        "being_ref",
        "content_type",
        "correlation_id",
        "envelope_id",
        "expires_at_ms",
        "issued_at_ms",
        "manifest_hash",
        "payload",
        "profile",
        "recipient",
        "reply_to",
        "schema",
        "sender",
        "signature",
        "wrapped_cek",
    }
)


class AuthorityChainSource:
    """Answers only callers that prove they are or were a body of this being."""

    def __init__(
        self, history: RootHistoryAuthority, bundle: Mapping[str, Any]
    ) -> None:
        self.history = history
        self.bundle = bundle

    def for_envelope(
        self, raw: bytes, *, local_origin: Mapping[str, Any], at_ms: int
    ) -> bytes | None:
        """The chain for one refused envelope, or None to refuse it in silence.

        The envelope signature is checked first, with the key that the named
        earlier manifest gives to its sender. That manifest must be one this
        body holds as history, where the sender was active, and the envelope
        must be fresh and addressed to this body.
        """
        try:
            observed_at = _uint(at_ms)
            value = _closed(_parse(raw), set(_ENVELOPE_FIELDS))
            issued = _uint(value["issued_at_ms"])
            expires = _uint(value["expires_at_ms"])
            index = next(
                (
                    position
                    for position, epoch in enumerate(self.history.historical)
                    if epoch.manifest.digest == value["manifest_hash"]
                ),
                None,
            )
            if (
                index is None
                or value["schema"] != SCHEMA
                or value["profile"] != PROFILE
                or value["being_ref"] != self.history.state.being_ref
                or value["content_type"] not in REQUEST_CONTENT_TYPES
                or value["reply_to"] is not None
                or not issued <= observed_at < expires
                or expires - issued > MAX_TTL_MS
            ):
                return None
            epoch = self.history.historical[index]
            sender = _sender(value["sender"])
            origin = {
                field: sender[field]
                for field in (
                    "body_ref",
                    "embodiment_id",
                    "incarnation_id",
                    "principal_id",
                )
            }
            if _origin_descriptor(epoch, origin, at_ms=issued) != sender:
                return None
            _verify_envelope_signature(value, epoch, sender, at_ms=issued)
            credential_id = next(
                row["embodiment_credential_id"]
                for row in epoch.manifest.value["embodiments"]
                if row["embodiment_id"] == local_origin["embodiment_id"]
                and row["status"] == "active"
            )
            if _recipient(value["recipient"]) != recipient_descriptor(
                RecipientTarget(epoch, credential_id), at_ms=issued
            ):
                return None
            return chain_document(self.bundle, index)
        except (
            CanonicalError,
            InvalidSignature,
            KeyError,
            StopIteration,
            TypeError,
            ValueError,
            VerificationError,
            WeaveProtocolError,
        ):
            return None


def open_peer_payload(
    raw: bytes,
    *,
    authority: RootAuthority,
    local_target: RecipientTarget,
    custody: PeerCustody,
    at_ms: int,
) -> OpenedPeerPayload:
    """Authenticate, authorize and decrypt one direct peer envelope."""

    try:
        observed_at = _uint(at_ms)
        value = _closed(
            _parse(raw),
            set(_ENVELOPE_FIELDS),
        )
        issued = _uint(value["issued_at_ms"])
        expires = _uint(value["expires_at_ms"])
        if (
            value["schema"] != SCHEMA
            or value["profile"] != PROFILE
            or value["being_ref"] != authority.state.being_ref
            or value["manifest_hash"] != authority.manifest.digest
            or value["content_type"] not in CONTENT_TYPES
            or not issued <= observed_at < expires
            or expires <= issued
            or expires - issued > MAX_TTL_MS
        ):
            raise PeerTransportError()
        envelope_id = _uuid(value["envelope_id"])
        correlation_id = _uuid(value["correlation_id"])
        reply_to = None if value["reply_to"] is None else _uuid(value["reply_to"])
        sender = _sender(value["sender"])
        origin = {
            field: sender[field]
            for field in ("body_ref", "embodiment_id", "incarnation_id", "principal_id")
            if field in sender
        }
        # body_ref is authority-relevant and cannot be reconstructed from an
        # embodiment ID. It is carried in the sender descriptor below.
        if "body_ref" not in sender:
            raise PeerTransportError()
        expected_sender = _origin_descriptor(authority, origin, at_ms=issued)
        if expected_sender != sender:
            raise PeerTransportError()
        recipient = _recipient(value["recipient"])
        expected_recipient = recipient_descriptor(local_target, at_ms=observed_at)
        if recipient != expected_recipient:
            raise PeerTransportError()
        _verify_envelope_signature(value, authority, sender, at_ms=issued)
        protected = _protected(value)
        wrapped = _closed(value["wrapped_cek"], {"ciphertext", "enc"})
        cek = custody.unwrap(
            recipient["encryption_kid"],
            unb64url(cast(str, wrapped["enc"]), length=32)
            + unb64url(cast(str, wrapped["ciphertext"]), length=48),
            _info(protected, recipient),
        )
        payload = _closed(value["payload"], {"ciphertext", "nonce"})
        plaintext = ChaCha20Poly1305(cek).decrypt(
            unb64url(cast(str, payload["nonce"]), length=12),
            unb64url(cast(str, payload["ciphertext"])),
            PAYLOAD_AAD_DOMAIN + canonical_bytes(protected),
        )
        if not plaintext or len(plaintext) > MAX_PAYLOAD_BYTES:
            raise PeerTransportError()
        document = json.loads(plaintext, object_pairs_hook=_unique_object)
        if not isinstance(document, Mapping) or canonical_bytes(document) != plaintext:
            raise PeerTransportError()
        return OpenedPeerPayload(
            envelope_id=envelope_id,
            correlation_id=correlation_id,
            reply_to=reply_to,
            content_type=cast(str, value["content_type"]),
            issued_at_ms=issued,
            expires_at_ms=expires,
            sender=copy.deepcopy(sender),
            recipient=copy.deepcopy(recipient),
            payload=copy.deepcopy(dict(document)),
        )
    except PeerTransportError:
        raise
    except (
        CanonicalError,
        InvalidSignature,
        InvalidTag,
        KeyError,
        TypeError,
        ValueError,
        VerificationError,
        WeaveProtocolError,
    ) as exception:
        raise PeerTransportError() from exception


class PeerDispatcher:
    """Open, replay-guard, dispatch, and encrypt one native peer call."""

    def __init__(
        self,
        *,
        authority: RootAuthority,
        local_origin: Mapping[str, Any],
        local_target: RecipientTarget,
        custody: PeerCustody,
        store: PeerExchangeStore,
        handlers: Mapping[str, tuple[str, PeerHandler]],
        clock: Clock,
        egress: MandatoryEgressController,
        egress_catalog_id: str,
        authority_chain: AuthorityChainSource | None = None,
    ) -> None:
        self.authority_chain = authority_chain
        self.authority = authority
        self.local_origin = copy.deepcopy(dict(local_origin))
        self.local_target = local_target
        self.custody = custody
        self.store = store
        self.handlers = dict(handlers)
        self.clock = clock
        if not isinstance(egress, MandatoryEgressController):
            raise PeerTransportError()
        self.egress = egress
        self.egress_catalog_id = egress_catalog_id
        egress.register_catalog(
            catalog_id=egress_catalog_id,
            path=store.path,
            resolve=lambda locator: store.resolve(locator),
            authorize=self._authorize_egress,
        )
        for response_path in RESPONSE_EGRESS.values():
            egress.register_path(response_path[0], egress_catalog_id)
        if (
            not self.handlers
            or not set(self.handlers) <= REQUEST_CONTENT_TYPES
            or any(
                response not in RESPONSE_CONTENT_TYPES
                for response, _ in self.handlers.values()
            )
        ):
            raise PeerTransportError()
        _origin_descriptor(authority, self.local_origin, at_ms=_uint(clock()))
        if local_target.authority.manifest.digest != authority.manifest.digest:
            raise PeerTransportError()

    def _authorize_egress(self, binding: OperationBinding) -> bool:
        try:
            _origin_descriptor(
                self.authority,
                self.local_origin,
                at_ms=_uint(self.clock()),
            )
        except (PeerTransportError, ValueError):
            return False
        return binding.authority_head == self.authority.state.head

    def dispatch(self, raw: bytes) -> bytes:
        try:
            opened = open_peer_payload(
                raw,
                authority=self.authority,
                local_target=self.local_target,
                custody=self.custody,
                at_ms=_uint(self.clock()),
            )
        except PeerTransportError as refusal:
            chain = (
                None
                if self.authority_chain is None
                else self.authority_chain.for_envelope(
                    raw, local_origin=self.local_origin, at_ms=_uint(self.clock())
                )
            )
            if chain is None:
                raise
            raise PeerAuthoritySuperseded(chain) from refusal
        if opened.reply_to is not None:
            raise PeerTransportError()
        configured = self.handlers.get(opened.content_type)
        if configured is None:
            raise PeerTransportError()
        response_type, handler = configured
        request_hash = hashlib.sha256(raw).hexdigest()
        claim = self.store.begin(opened.envelope_id, request_hash)
        if claim.response is not None:
            return self.egress.release(
                self.egress.binding(self.egress_catalog_id, opened.envelope_id),
                claim.response,
                lambda response: response,
            )
        try:
            request_payload_sha256 = hashlib.sha256(
                canonical_bytes(opened.payload)
            ).hexdigest()
            response_payload = self.store.logical_response(
                opened.correlation_id,
                opened.content_type,
                request_payload_sha256,
            )
            if response_payload is None:
                response_payload = handler(opened.payload)
            response_payload_bytes = canonical_bytes(response_payload)
            now = _uint(self.clock())
            if now >= opened.expires_at_ms:
                raise PeerTransportError()
            response = seal_peer_payload(
                response_payload,
                content_type=response_type,
                sender_authority=self.authority,
                sender_origin=self.local_origin,
                recipient_target=RecipientTarget(
                    self.authority, opened.sender["credential_id"]
                ),
                custody=self.custody,
                issued_at_ms=now,
                expires_at_ms=opened.expires_at_ms,
                envelope_id=str(
                    uuid.uuid5(_RESPONSE_NAMESPACE, f"response:{opened.envelope_id}")
                ),
                correlation_id=opened.correlation_id,
                reply_to=opened.envelope_id,
            )
            response_path, response_stage = RESPONSE_EGRESS[response_type]
            sibling_embodiments = (
                opened.sender["embodiment_id"],
                opened.recipient["embodiment_id"],
            )
            persisted = self.store.finish(
                claim,
                response,
                egress=PeerEgressSpec(
                    controller=self.egress,
                    catalog_id=self.egress_catalog_id,
                    path_id=response_path,
                    deadline_ms=opened.expires_at_ms,
                    authority_head=self.authority.state.head,
                    sibling_embodiments=sibling_embodiments,
                    projection=lambda native: _conversation_projection(
                        controller=self.egress,
                        payload=opened.payload,
                        authority=self.authority,
                        local_target=self.local_target,
                        custody=self.custody,
                        at_ms=now,
                        operation_id=opened.envelope_id,
                        native=native,
                        sender=self.authority.state.being_ref,
                        recipient=opened.sender["credential_id"],
                        mirror_recipient=self.local_target.credential_id,
                        thread_id=opened.correlation_id,
                        stage=response_stage,
                        private_receipt=self.egress.selects_private_sibling(
                            response_path, sibling_embodiments
                        ),
                    ),
                ),
                logical_request=(
                    opened.correlation_id,
                    opened.content_type,
                    request_payload_sha256,
                    response_payload_bytes,
                ),
            )
            return self.egress.release(
                self.egress.binding(self.egress_catalog_id, opened.envelope_id),
                persisted,
                lambda value: value,
            )
        except Exception:
            self.store.abort(claim)
            raise


class PeerClient:
    """Prepare stable encrypted requests and validate exact encrypted replies."""

    def __init__(
        self,
        *,
        authority: RootAuthority,
        local_origin: Mapping[str, Any],
        local_target: RecipientTarget,
        custody: PeerCustody,
        outbox: PeerOutbox,
        round_trip: RoundTrip,
        clock: Clock,
        egress: MandatoryEgressController,
        egress_catalog_id: str,
        endpoint_identity: str = "in-process://peer/dm-peer/v1",
        target_resolver: TargetResolver | None = None,
        egress_prebound: bool = False,
        authority_receiver: AuthorityReceiver | None = None,
    ) -> None:
        self.authority_receiver = authority_receiver
        self.authority = authority
        self.local_origin = copy.deepcopy(dict(local_origin))
        self.local_target = local_target
        self.custody = custody
        self.outbox = outbox
        self.round_trip = round_trip
        self.clock = clock
        self.endpoint_identity = _text(endpoint_identity, 1024)
        self.target_resolver = target_resolver or self._target
        if not isinstance(egress, MandatoryEgressController):
            raise PeerTransportError()
        self.egress = egress
        self.egress_catalog_id = egress_catalog_id
        if egress_prebound:
            outbox.require_egress(egress, egress_catalog_id)
        else:
            outbox.bind_egress(
                egress,
                catalog_id=egress_catalog_id,
                authorize=self._authorize_egress,
            )
        _origin_descriptor(authority, self.local_origin, at_ms=_uint(clock()))
        if local_target.authority.manifest.digest != authority.manifest.digest:
            raise PeerTransportError()

    def _target(self, embodiment_id: str) -> RecipientTarget:
        rows = [
            row
            for row in self.authority.manifest.value["embodiments"]
            if row["embodiment_id"] == embodiment_id and row["status"] == "active"
        ]
        if len(rows) != 1:
            raise PeerTransportError()
        return RecipientTarget(
            self.authority, cast(str, rows[0]["embodiment_credential_id"])
        )

    def _authorize_egress(self, binding: OperationBinding) -> bool:
        try:
            now = _uint(self.clock())
            _origin_descriptor(self.authority, self.local_origin, at_ms=now)
            carrier = self.outbox.carrier_binding(binding.locator)
            target = self.target_resolver(str(carrier["target_embodiment_id"]))
            descriptor = recipient_descriptor(target, at_ms=now)
            return (
                binding.authority_head == self.authority.state.head
                and carrier["authority_head"] == self.authority.state.head
                and carrier["endpoint_identity"] == self.endpoint_identity
                and carrier["endpoint_sha256"]
                == hashlib.sha256(self.endpoint_identity.encode()).hexdigest()
                and descriptor["credential_id"] == carrier["target_credential_id"]
                and descriptor["embodiment_id"] == carrier["target_embodiment_id"]
            )
        except (PeerTransportError, ValueError, KeyError, TypeError):
            return False

    def call(
        self,
        payload: Mapping[str, Any],
        *,
        recipient_target: RecipientTarget,
        request_content_type: str,
        response_content_type: str,
        correlation_id: str,
        deadline_ms: int,
    ) -> Mapping[str, Any]:
        correlation_id = _uuid(correlation_id)
        deadline = _uint(deadline_ms)
        now = _uint(self.clock())
        if (
            request_content_type not in REQUEST_CONTENT_TYPES
            or response_content_type not in RESPONSE_CONTENT_TYPES
            or not now < deadline <= now + MAX_TTL_MS
        ):
            raise PeerTransportError()
        try:
            requested_recipient = recipient_descriptor(recipient_target, at_ms=now)
            current_target = self.target_resolver(requested_recipient["embodiment_id"])
            current_recipient = recipient_descriptor(current_target, at_ms=now)
        except PeerTransportError:
            raise
        except ValueError:
            raise PeerTransportError() from None
        if current_recipient != requested_recipient:
            raise PeerTransportError()
        logical_request_id = str(
            uuid.uuid5(
                _REQUEST_NAMESPACE,
                f"{correlation_id}:{recipient_target.credential_id}",
            )
        )
        endpoint_sha256 = hashlib.sha256(self.endpoint_identity.encode()).hexdigest()
        plan = {
            "schema": "dm.peer-call-plan/v3",
            "being_ref": self.authority.state.being_ref,
            "manifest_hash": self.authority.manifest.digest,
            "authority_head": self.authority.state.head,
            "correlation_id": correlation_id,
            "logical_request_id": logical_request_id,
            "request_content_type": request_content_type,
            "response_content_type": response_content_type,
            "sender": self.local_origin,
            "recipient_credential_id": current_recipient["credential_id"],
            "recipient_embodiment_id": current_recipient["embodiment_id"],
            "endpoint_identity": self.endpoint_identity,
            "endpoint_sha256": endpoint_sha256,
            "payload": copy.deepcopy(dict(payload)),
        }
        plan_hash = hashlib.sha256(canonical_bytes(plan)).hexdigest()

        def legacy_plan_hash(request: bytes) -> str:
            value = _parse(request)
            expires_at_ms = _uint(value.get("expires_at_ms"))
            legacy_plan = {
                "schema": "dm.peer-call-plan/v1",
                "being_ref": self.authority.state.being_ref,
                "manifest_hash": self.authority.manifest.digest,
                "correlation_id": correlation_id,
                "envelope_id": logical_request_id,
                "deadline_ms": expires_at_ms,
                "request_content_type": request_content_type,
                "response_content_type": response_content_type,
                "sender": self.local_origin,
                "recipient_credential_id": current_recipient["credential_id"],
                "payload": copy.deepcopy(dict(payload)),
            }
            return hashlib.sha256(canonical_bytes(legacy_plan)).hexdigest()

        egress_spec = PeerEgressSpec(
            controller=self.egress,
            catalog_id=self.egress_catalog_id,
            path_id=REQUEST_EGRESS[request_content_type][0],
            deadline_ms=deadline,
            authority_head=self.authority.state.head,
            projection=lambda native: _conversation_projection(
                controller=self.egress,
                payload=payload,
                authority=self.authority,
                local_target=self.local_target,
                custody=self.custody,
                at_ms=now,
                operation_id=logical_request_id,
                native=native,
                sender=self.authority.state.being_ref,
                recipient=current_target.authority.state.being_ref,
                mirror_recipient=current_recipient["credential_id"],
                thread_id=correlation_id,
                stage=REQUEST_EGRESS[request_content_type][1],
                outgoing_origin=self.local_origin,
            ),
            target_credential_id=current_recipient["credential_id"],
            target_embodiment_id=current_recipient["embodiment_id"],
            endpoint_identity=self.endpoint_identity,
            sibling_embodiments=(
                self.local_origin["embodiment_id"],
                current_recipient["embodiment_id"],
            ),
        )
        carrier = self.outbox.get_or_create_carrier(
            logical_request_id,
            plan_hash,
            lambda _generation, carrier_envelope_id: seal_peer_payload(
                payload,
                content_type=request_content_type,
                sender_authority=self.authority,
                sender_origin=self.local_origin,
                recipient_target=current_target,
                custody=self.custody,
                issued_at_ms=now,
                expires_at_ms=deadline,
                correlation_id=correlation_id,
                envelope_id=carrier_envelope_id,
            ),
            now_ms=now,
            compatible_plan_sha256=legacy_plan_hash,
            egress=egress_spec,
        )
        raw_request = carrier.request
        if now >= carrier.deadline_ms:
            raise PeerTransportError()
        try:
            raw_response = self.egress.release(
                self.egress.binding(
                    self.egress_catalog_id, carrier.egress_operation_id
                ),
                raw_request,
                self.round_trip,
            )
        except PeerAuthoritySuperseded as refusal:
            if self.authority_receiver is None:
                raise
            raise PeerAuthorityOutcome(
                self.authority_receiver(refusal.chain)
            ) from refusal
        except (PeerTransportError, NativeEgressError):
            raise
        except (ConnectionError, OSError, TimeoutError) as exception:
            raise PeerTransportAmbiguous() from exception
        try:
            response = open_peer_payload(
                raw_response,
                authority=self.authority,
                local_target=self.local_target,
                custody=self.custody,
                at_ms=_uint(self.clock()),
            )
            expected_recipient = current_recipient
            if (
                response.content_type != response_content_type
                or response.correlation_id != correlation_id
                or response.reply_to != carrier.envelope_id
                or response.sender["credential_id"]
                != expected_recipient["credential_id"]
                or response.sender["embodiment_id"]
                != expected_recipient["embodiment_id"]
            ):
                raise PeerTransportError()
        except PeerTransportError as exception:
            raise PeerTransportAmbiguous() from exception
        return copy.deepcopy(dict(response.payload))


@dataclass(frozen=True)
class PeerClientContext:
    """Verified local custody and outbox used to construct one endpoint client."""

    authority: RootAuthority
    local_origin: Mapping[str, Any]
    local_target: RecipientTarget
    custody: PeerCustody
    outbox: PeerOutbox
    clock: Clock
    egress: MandatoryEgressController
    egress_catalog_id: str
    endpoints: Mapping[str, tuple[str, float]] = field(default_factory=dict)
    round_trip_factory: RoundTripFactory = field(
        default=lambda endpoint, timeout: http_peer_round_trip(
            endpoint, timeout_seconds=timeout
        )
    )
    state_root: Path | None = None

    def __post_init__(self) -> None:
        self.outbox.bind_egress(
            self.egress,
            catalog_id=self.egress_catalog_id,
            authorize=self._authorize_egress,
        )

    def _authorize_egress(self, binding: OperationBinding) -> bool:
        try:
            now = _uint(self.clock())
            _origin_descriptor(self.authority, self.local_origin, at_ms=now)
            carrier = self.outbox.carrier_binding(binding.locator)
            embodiment_id = str(carrier["target_embodiment_id"])
            endpoint = self.endpoints[embodiment_id][0]
            target = self.target(embodiment_id)
            descriptor = recipient_descriptor(target, at_ms=now)
            return (
                binding.authority_head == self.authority.state.head
                and carrier["authority_head"] == self.authority.state.head
                and carrier["endpoint_identity"] == endpoint
                and carrier["endpoint_sha256"]
                == hashlib.sha256(endpoint.encode()).hexdigest()
                and descriptor["credential_id"] == carrier["target_credential_id"]
                and descriptor["embodiment_id"] == embodiment_id
            )
        except (PeerTransportError, ValueError, KeyError, TypeError):
            return False

    def receive_authority(self, chain: bytes) -> str:
        """Verify a sibling's chain against this body's own bundle and retain it."""
        assert self.state_root is not None
        try:
            return receive_chain(self.state_root, chain)
        except AuthorityChainError as exception:
            return exception.code
        except OSError:
            return "authority_update_not_retained"

    def target(self, embodiment_id: str) -> RecipientTarget:
        embodiment_id = _text(embodiment_id)
        rows = [
            row
            for row in self.authority.manifest.value["embodiments"]
            if row["embodiment_id"] == embodiment_id and row["status"] == "active"
        ]
        if len(rows) != 1:
            raise PeerTransportError()
        return RecipientTarget(
            self.authority, cast(str, rows[0]["embodiment_credential_id"])
        )

    def client(
        self, embodiment_id: str, endpoint: str, round_trip: RoundTrip
    ) -> PeerClient:
        self.target(embodiment_id)
        return PeerClient(
            authority=self.authority,
            local_origin=self.local_origin,
            local_target=self.local_target,
            custody=self.custody,
            outbox=self.outbox,
            round_trip=round_trip,
            clock=self.clock,
            egress=self.egress,
            egress_catalog_id=self.egress_catalog_id,
            endpoint_identity=endpoint,
            target_resolver=self.target,
            egress_prebound=True,
            authority_receiver=(
                None if self.state_root is None else self.receive_authority
            ),
        )

    def configured(self, embodiment_id: str) -> tuple[RecipientTarget, PeerClient]:
        """Resolve one exact configured peer without accepting an endpoint per call."""

        target = self.target(embodiment_id)
        configuration = self.endpoints.get(embodiment_id)
        if configuration is None:
            raise PeerTransportError()
        endpoint, timeout_seconds = configuration
        round_trip = self.round_trip_factory(endpoint, timeout_seconds)
        return target, self.client(embodiment_id, endpoint, round_trip)


def http_peer_round_trip(url: str, *, timeout_seconds: float) -> RoundTrip:
    """Create a bounded direct HTTP(S) carrier for one trusted endpoint."""

    parsed = urlsplit(url)
    try:
        port = parsed.port
    except ValueError as exception:
        raise PeerTransportError() from exception
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path != "/dm-peer/v1"
        or isinstance(timeout_seconds, bool)
        or not 0 < timeout_seconds <= 30
    ):
        raise PeerTransportError()
    host = parsed.hostname

    def round_trip(raw: bytes) -> bytes:
        connection_class: type[http.client.HTTPConnection]
        if parsed.scheme == "https":
            connection_class = http.client.HTTPSConnection
        else:
            connection_class = http.client.HTTPConnection
        connection = connection_class(host, port, timeout=timeout_seconds)
        try:
            connection.request(
                "POST",
                "/dm-peer/v1",
                body=raw,
                headers={"Content-Type": "application/vnd.daimon.peer+jcs"},
            )
            response = connection.getresponse()
            body = response.read(MAX_ENVELOPE_BYTES + 1)
            if response.status == 503 or response.status in _RETRYABLE_CLIENT_STATUS:
                # The peer did not take ownership of these bytes and may accept
                # the same envelope later, so the outcome stays undetermined.
                raise PeerTransportAmbiguous()
            if 400 <= response.status < 500:
                # Any other 4xx is the peer's definite answer about these exact
                # bytes: it refused to frame, open or dispatch the envelope, so
                # the remote effect cannot have completed. Resending identical
                # bytes cannot change that answer, which makes this a rejection
                # rather than an undetermined outcome. That classification reads
                # no body: a rejecting peer owes no explanation to a caller that
                # does not prove who it is. Only a caller whose signature proves
                # that it is or was a body gets the public authority chain, and
                # it is still a rejection; the chain is untrusted until verified.
                if (
                    response.status == 400
                    and response.headers.get("Content-Type") == CHAIN_CONTENT_TYPE
                    and 1 <= len(body) <= MAX_CHAIN_BYTES
                ):
                    raise PeerAuthoritySuperseded(body)
                raise PeerTransportError()
            lengths = response.headers.get_all("Content-Length", failobj=[])
            try:
                declared = int(lengths[0]) if len(lengths) == 1 else -1
            except ValueError:
                declared = -1
            if (
                response.status != 200
                or response.headers.get("Content-Type")
                != "application/vnd.daimon.peer+jcs"
                or not 1 <= len(body) <= MAX_ENVELOPE_BYTES
                or declared != len(body)
            ):
                # An unexpected status, or a 200 whose body is not one intact
                # envelope, leaves the remote effect undetermined.
                raise PeerTransportAmbiguous()
            return body
        except PeerTransportError:
            raise
        except (http.client.HTTPException, OSError, TimeoutError) as exception:
            raise PeerTransportAmbiguous() from exception
        finally:
            connection.close()

    return round_trip


def protocol_handlers(
    *,
    resolver: ScopeResolver,
    signer: EventSigner,
    scope_store: ScopeExchangeStore,
    sync_engine: SyncEngine,
    we_lane: WeConversation | None = None,
) -> dict[str, tuple[str, PeerHandler]]:
    """Bind native transport only to the existing scope, sync and `/we` lanes."""

    def serve_scope(payload: Mapping[str, Any]) -> Mapping[str, Any]:
        return serve_scope_request(resolver, signer, scope_store, payload)

    def serve_sync(payload: Mapping[str, Any]) -> Mapping[str, Any]:
        return sync_engine.serve(payload)

    handlers: dict[str, tuple[str, PeerHandler]] = {
        SCOPE_REQUEST: (SCOPE_RESPONSE, serve_scope),
        SYNC_REQUEST: (SYNC_DELTA, serve_sync),
    }
    if we_lane is not None:

        def serve_conversation(payload: Mapping[str, Any]) -> Mapping[str, Any]:
            # A malformed or unauthorized conversation is one stable carrier
            # refusal; the lane's own reasons stay inside the lane.
            try:
                return we_lane.intake(payload)
            except (WeLaneError, SealedDeliveryError) as exception:
                raise PeerTransportError() from exception

        handlers[WE_MESSAGE_CONTENT_TYPE] = (
            WE_RECEIPT_CONTENT_TYPE,
            serve_conversation,
        )
    return handlers


__all__ = [
    "CONTENT_TYPES",
    "MAX_ENVELOPE_BYTES",
    "AuthorityChainSource",
    "KeystorePeerCustody",
    "OpenedPeerPayload",
    "PeerAuthorityOutcome",
    "PeerAuthoritySuperseded",
    "PeerClaim",
    "PeerClient",
    "PeerClientContext",
    "PeerCustody",
    "PeerDispatcher",
    "PeerExchangeStore",
    "PeerOutbox",
    "PeerTransportAmbiguous",
    "PeerTransportBusy",
    "PeerTransportConflict",
    "PeerTransportError",
    "http_peer_round_trip",
    "open_peer_payload",
    "protocol_handlers",
    "seal_peer_payload",
]
