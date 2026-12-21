"""Authenticated method dispatcher for one hosted embodiment Weave runtime."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import sqlite3
import stat
import time
import unicodedata
import uuid
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, cast

from .canonical import CanonicalError, b64url, canonical_bytes, unb64url
from .cluster import (
    ClusterEvidenceError,
    FenceVerifier,
    projection_receipt_payload,
    reconcile_effect_receipt,
    validate_effect_receipt,
)
from .communication import (
    MESSAGE_PAYLOAD_SCHEMA,
    CommunicationError,
    CommunicationStore,
    select_persisted_schema,
)
from .curator import CuratorCoordinator, CuratorError
from .human_review import HumanReviewCoordinator, HumanReviewError
from .labels import LabelError, LabelIndex
from .ledger import (
    SCHEMA_VERSION,
    Ledger,
    LedgerAuthoringExpired,
    LedgerEquivocationError,
    LedgerError,
    LedgerGapError,
    LedgerStateError,
)
from .local_api import (
    MAX_CLOCK_SKEW_MS,
    MAX_FRAME_BYTES,
    LocalApiError,
    LocalCapability,
    authenticate_request,
    create_response,
    verify_response,
)
from .memory_policy import (
    MemoryExecutionError,
    MemoryPolicyError,
    MemoryPolicyExecutor,
    evaluate_memory_candidate,
    memory_checkpoint,
)
from .memory_projection import MemoryProjectionError, current_memory_projection
from .messaging import GroupMessaging, MessagingChannel, MessagingDelivery
from .native_egress import READER_CONTROL_SCHEMA, NativeEgressError
from .peer_transport import (
    PeerClientContext,
    PeerTransportAmbiguous,
    PeerTransportBusy,
    PeerTransportConflict,
    PeerTransportError,
)
from .projections import ProjectionEngine, ProjectionError
from .relationship_store import (
    RelationshipServiceContext,
    RelationshipStoreError,
    blocking_active_tribes,
)
from .relationships import (
    RelationshipError,
    relationship_event_occurred_at,
    relationship_event_subject,
    validate_relationship_event_payload,
)
from .routes import RouteAmbiguous, RouteCoordinator, RouteError
from .scopes import ScopeError, ScopeResolver
from .sealed import SealedDeliveryError
from .sources import SourceError, SourceServiceContext
from .species import APPLICATION_EVENT_KIND, SpeciesError, SpeciesServiceContext
from .sync import SyncEngine, SyncProtocolError, validate_receipt
from .we_messaging import (
    DEFAULT_WE_TTL_MS,
    MAX_ADDRESSEES,
    MAX_TEXT_BYTES,
    MAX_WE_TTL_MS,
    WE_EGRESS_ERROR_CODES,
    WE_MESSAGE_CONTENT_TYPE,
    WE_RECEIPT_CONTENT_TYPE,
    WE_RECEIPT_SCHEMA,
    WeConversation,
    WeDeliveryError,
    WeLaneError,
)
from .weave import DECISIONS, SENSITIVITIES, EventSigner, WeaveProtocolError

METHODS: Final = frozenset(
    {
        "runtime.status",
        "we.decide",
        "we.diff",
        "we.heads",
        "we.event.get",
        "we.observe",
        "we.propose",
        "we.projection.receipt",
        "we.preview",
        "we.projection.get",
        "we.projection.rebuild",
        "we.sync.pull",
        "we.conversation.page",
        "we.sync.request",
        "we.sync.serve",
        "we.sync.validate-receipt",
    }
)
RECEIVING_CONTROL_METHODS: Final = frozenset({"runtime.reader-selection"})
# Owner publication control (#629): status, pause, resume and reconcile of one
# publication resource across the views this body serves.
PUBLICATION_CONTROL_METHODS: Final = frozenset(
    {
        "publication.status",
        "publication.pause",
        "publication.resume",
        "publication.reconcile",
    }
)
PEER_METHODS: Final = frozenset({"we.converse", "we.sync.peer-pull"})
MESSAGING_METHODS: Final = frozenset(
    {"messaging.inbox", "messaging.send", "messaging.delivery", "messaging.reply"}
)
# Exact retries of these read-only methods are always reconciled against current
# state (_receiving_response, _messaging_response), so their journal rows only
# bridge a client's retry window. Without retention every poll adds its full
# response to the ledger and runtime.status' integrity check scans all of it.
OBSERVATION_RPC_RETENTION_METHODS: Final = ("messaging.inbox", "runtime.status")
OBSERVATION_RPC_RETENTION_MS: Final = 3_600_000
OBSERVATION_RPC_PRUNE_BATCH: Final = 256
_MESSAGING_CHANNEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
COMMUNICATION_METHODS: Final = frozenset(
    {
        "communication.accept",
        "communication.attempt",
        "communication.claim",
        "communication.compact",
        "communication.cursor.advance",
        "communication.delivery",
        "communication.page",
        "communication.rebuild-plan",
        "communication.receipt.record",
        "communication.result",
        "communication.route-ack",
    }
)
ROUTE_METHODS: Final = frozenset({"route.inspect", "route.submit"})
MEMORY_METHODS: Final = frozenset({"memory.evaluate", "memory.execute"})
BODY_METHODS: Final = frozenset({"memory.context"})
CURATOR_METHODS: Final = frozenset(
    {"curator.claim", "curator.complete", "curator.enqueue", "curator.inspect"}
)
REVIEW_METHODS: Final = frozenset(
    {
        "review.authorize",
        "review.revoke",
        "review.request",
        "review.queue",
        "review.inspect",
        "review.decision.draft",
        "review.decision.submit",
        "review.execute",
    }
)
SCOPE_METHODS: Final = frozenset(
    {
        "scope.me",
        "scope.resolve",
        "scope.tribe",
        "scope.we",
        "scope.we.diff",
        "scope.we.sync-plan",
    }
)
SPECIES_METHODS: Final = frozenset(
    {
        "species.apply",
        "species.genesis.ingest",
        "species.incoming",
        "species.release.ingest",
        "species.rollback",
    }
)
SOURCE_METHODS: Final = frozenset(
    {
        "source.assess",
        "source.claim",
        "source.content.put",
        "source.cursor.create",
        "source.diff",
        "source.incoming",
        "source.import.decide",
        "source.projection",
        "source.promote",
        "source.publication.append",
        "source.pull",
        "source.status",
    }
)
RELATIONSHIP_METHOD_KINDS: Final = {
    "relationship.accept": "matrix/relationship-acceptance",
    "relationship.card.publish": "matrix/relationship-card",
    "relationship.close": "matrix/relationship-close",
    "relationship.grant": "matrix/relationship-grant",
    "relationship.grant.accept": "matrix/relationship-grant-acceptance",
    "relationship.grant.relinquish": "matrix/relationship-grant-revocation",
    "relationship.grant.revoke": "matrix/relationship-grant-revocation",
    "relationship.offer": "matrix/relationship-offer",
    "tribe.declare": "matrix/tribe-declaration",
    "tribe.expel": "matrix/tribe-membership-expulsion",
    "tribe.founder.accept": "matrix/tribe-founder-acceptance",
    "tribe.founder.transfer": "matrix/tribe-founder-transfer",
    "tribe.invite": "matrix/tribe-invitation",
    "tribe.leave": "matrix/tribe-membership-leave",
    "tribe.membership.accept": "matrix/tribe-membership-acceptance",
}
_SINGLE_ACTIVE_TRIBE_METHODS: Final = frozenset(
    {"tribe.declare", "tribe.membership.accept"}
)
RELATIONSHIP_METHODS: Final = frozenset(
    {
        *RELATIONSHIP_METHOD_KINDS,
        "relationship.cursor",
        "relationship.disclose",
        "relationship.event.ingest",
        "relationship.snapshot",
        "relationship.status",
    }
)
SERVICE_METHODS: Final = (
    BODY_METHODS
    | METHODS
    | RECEIVING_CONTROL_METHODS
    | PUBLICATION_CONTROL_METHODS
    | COMMUNICATION_METHODS
    | CURATOR_METHODS
    | MEMORY_METHODS
    | PEER_METHODS
    | REVIEW_METHODS
    | ROUTE_METHODS
    | SCOPE_METHODS
    | SPECIES_METHODS
    | SOURCE_METHODS
    | RELATIONSHIP_METHODS
)

# Bootstrap/rebirth must never mint one bearer capability for the complete
# service surface.  These profiles are deliberately disjoint: compromise of
# one client key cannot be used as a signer oracle for another mutation
# family.  ``observe`` is the safe default client; every mutating family is an
# explicit separate custody slot and client configuration.
OBSERVE_METHODS: Final = frozenset(
    {
        "communication.page",
        "curator.inspect",
        "memory.context",
        "memory.evaluate",
        "relationship.cursor",
        "relationship.disclose",
        "relationship.snapshot",
        "relationship.status",
        "review.inspect",
        "review.queue",
        "route.inspect",
        "runtime.status",
        "scope.me",
        "scope.resolve",
        "scope.tribe",
        "scope.we",
        "scope.we.diff",
        "scope.we.sync-plan",
        "source.assess",
        "source.diff",
        "source.incoming",
        "source.projection",
        "source.status",
        "species.incoming",
        "we.diff",
        "we.heads",
        "we.event.get",
        "we.observe",
        "we.preview",
        "we.conversation.page",
        "we.projection.get",
        "we.sync.serve",
        "we.sync.validate-receipt",
    }
)

WE_CONVERSE_DEADLINE_MS: Final = 30_000

OPERATOR_CAPABILITY_PROFILES: Final = {
    "observe": OBSERVE_METHODS,
    "weave": (METHODS | PEER_METHODS) - OBSERVE_METHODS,
    "communication": COMMUNICATION_METHODS - OBSERVE_METHODS,
    "curator": CURATOR_METHODS - OBSERVE_METHODS,
    "memory": MEMORY_METHODS - OBSERVE_METHODS,
    "relationships": RELATIONSHIP_METHODS - OBSERVE_METHODS,
    "review": REVIEW_METHODS - OBSERVE_METHODS,
    "routes": ROUTE_METHODS - OBSERVE_METHODS,
    "sources": SOURCE_METHODS - OBSERVE_METHODS,
    "species": SPECIES_METHODS - OBSERVE_METHODS,
}

Clock = Callable[[], int]


# Reply refusals that mean the parent's audience could not be preserved exactly.
_ROUTE_REFUSALS = frozenset(
    {
        "route_not_tribe_message",
        "route_payload_pruned",
        "route_target_unknown",
        "unknown_message",
    }
)
_REPLY_AUDIENCE_REFUSALS = frozenset(
    {
        "tribe_reply_audience_unresolved",
        "tribe_reply_channel_mismatch",
        "tribe_reply_destination_mismatch",
        "tribe_reply_parent_unknown",
        "tribe_reply_thread_mismatch",
    }
)


class ServiceError(ValueError):
    """A fully authenticated method request was invalid or refused."""

    def __init__(self, code: str, *, retryable: bool = False) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable


def _we_conversation_entry(event: Mapping[str, Any]) -> dict[str, Any] | None:
    """One readable row of the being's own conversation, or None.

    Membership in the lane is read off signed facts: a `/we` message intent, or a
    receipt whose recipient is an embodiment rather than a relationship. Anything
    else belongs to another lane and is left alone.
    """
    payload = event.get("payload")
    if not isinstance(payload, Mapping):
        return None
    origin = event.get("origin")
    author = origin.get("embodiment_id") if isinstance(origin, Mapping) else None
    occurred = event.get("occurred_at_ms")
    event_id = event.get("event_id")
    if (
        not isinstance(author, str)
        or type(occurred) is not int
        or not isinstance(event_id, str)
    ):
        return None
    subject = event.get("subject")
    if subject == "communication":
        intent = payload.get("intent")
        body = payload.get("body")
        if (
            payload.get("schema") != MESSAGE_PAYLOAD_SCHEMA
            or not isinstance(intent, Mapping)
            or intent.get("scope") != "/we"
            or not isinstance(body, Mapping)
        ):
            return None
        addressees = body.get("addressee")
        return {
            "addressees": (
                [str(row) for row in addressees] if isinstance(addressees, list) else []
            ),
            "author": author,
            "event_id": event_id,
            "kind": "message",
            "occurred_at_ms": occurred,
            "text": body.get("text"),
            "thread_id": intent.get("thread_id"),
        }
    if subject == "communication-receipt":
        if (
            payload.get("schema") != WE_RECEIPT_SCHEMA
            or payload.get("recipient_type") != "embodiment"
        ):
            return None
        reference = payload.get("message_ref")
        message_id = (
            reference.get("event_id") if isinstance(reference, Mapping) else None
        )
        return {
            "author": author,
            "event_id": event_id,
            "kind": "receipt",
            "message_id": message_id,
            "occurred_at_ms": occurred,
            "outcome": payload.get("outcome"),
            "thread_id": payload.get("thread_id"),
        }
    return None


def _tribe_delivery(delivery: Any) -> bool:
    """A tribe channel: reader-gated group delivery or the host mailbox."""
    from .mailbox import MailboxChannel

    return isinstance(delivery, (GroupMessaging, MailboxChannel))


def _closed(value: Any, fields: set[str]) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ServiceError("invalid_params")
    return value


def _uuid(value: Any) -> str:
    if not isinstance(value, str):
        raise ServiceError("invalid_params")
    try:
        parsed = uuid.UUID(value)
    except ValueError as exception:
        raise ServiceError("invalid_params") from exception
    if str(parsed) != value:
        raise ServiceError("invalid_params")
    return value


def _uint(value: Any, *, minimum: int = 0, maximum: int = 2**53 - 1) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not minimum <= value <= maximum
    ):
        raise ServiceError("invalid_params")
    return value


def _optional_text(value: Any, maximum: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not 1 <= len(value.encode("utf-8")) <= maximum:
        raise ServiceError("invalid_params")
    return value


def _event_ids(value: Any) -> list[str]:
    if not isinstance(value, list) or len(value) > 64 or value != sorted(set(value)):
        raise ServiceError("invalid_params")
    return [_uuid(item) for item in value]


def _text_refs(value: Any) -> list[str]:
    if (
        not isinstance(value, list)
        or len(value) > 256
        or value != sorted(set(value))
        or any(
            not isinstance(item, str) or not 1 <= len(item.encode("utf-8")) <= 256
            for item in value
        )
    ):
        raise ServiceError("invalid_params")
    return list(value)


def _transport(value: Any) -> Mapping[str, str]:
    transport = _closed(value, {"principal_id", "scheme"})
    for field in ("scheme", "principal_id"):
        item = transport[field]
        if not isinstance(item, str) or not 1 <= len(item.encode("utf-8")) <= 128:
            raise ServiceError("invalid_transport_binding")
    return copy.deepcopy(dict(transport))


@dataclass(frozen=True)
class MessagingServiceContext:
    """Trusted owner-local channel assignments, never model-supplied authority."""

    channels: Mapping[str, MessagingChannel | GroupMessaging]
    client_channels: Mapping[str, frozenset[str]]
    deliveries: Mapping[str, MessagingDelivery | GroupMessaging] = dataclass_field(
        default_factory=dict
    )
    capability_guard: Callable[[LocalCapability], None] | None = None
    labels: LabelIndex | None = None


@dataclass(frozen=True)
class ReceivingServiceContext:
    """Verified owner composition of one independently keyed control surface."""

    capability_id: str
    channels: Mapping[str, GroupMessaging]

    def __post_init__(self) -> None:
        object.__setattr__(self, "channels", MappingProxyType(dict(self.channels)))


@dataclass(frozen=True)
class LoadedStoreBinding:
    """One boot-validated store locator, not a hash of mutable database data."""

    path: Path
    identity: tuple[int, int, int, int]
    observation: bytes

    @staticmethod
    def file_identity(path: Path) -> tuple[int, int, int, int]:
        info = path.lstat()
        if (
            not path.is_absolute()
            or path.resolve() != path
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            raise ServiceError("loaded_store_binding_invalid")
        return info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode)

    @classmethod
    def capture(
        cls, path: Path, *, metadata: Mapping[str, str] | None = None
    ) -> LoadedStoreBinding:
        """Read schema metadata after the owning loader's validation, without DDL.

        The caller retains native lifecycle ownership around validation/capture.
        This observes the layout; it does not replace the owning store validator.
        """
        try:
            before = cls.file_identity(path)
            if any(
                path.with_name(path.name + suffix).exists()
                for suffix in ("-journal", "-wal", "-shm")
            ):
                raise ServiceError("loaded_store_capture_busy")
            versions = {}
            with closing(
                sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
            ) as db:
                layout = db.execute(
                    "SELECT type, tbl_name, name, sql FROM sqlite_schema ORDER BY name"
                ).fetchall()
                for role, table in (metadata or {}).items():
                    if table not in {"metadata", "communication_meta"}:
                        raise ServiceError("loaded_store_metadata_invalid")
                    row = db.execute(
                        f"SELECT value FROM {table} WHERE key='schema_version'"
                    ).fetchone()
                    if row is None or str(int(row[0])) != row[0]:
                        raise ServiceError("loaded_store_metadata_invalid")
                    versions[role] = int(row[0])
            if cls.file_identity(path) != before:
                raise ServiceError("loaded_store_replaced")
            observed = {
                "locator_sha256": hashlib.sha256(
                    canonical_bytes(str(path))
                ).hexdigest(),
                "device": before[0],
                "inode": before[1],
                "owner_uid": before[2],
                "mode": before[3],
                "layout_sha256": hashlib.sha256(canonical_bytes(layout)).hexdigest(),
                "schema_versions": versions,
            }
            return cls(path, before, canonical_bytes(observed))
        except (OSError, sqlite3.Error, TypeError, ValueError) as error:
            raise ServiceError("loaded_store_capture_rejected") from error

    def verify(self) -> None:
        try:
            if self.file_identity(self.path) != self.identity:
                raise ServiceError("loaded_store_replaced")
        except OSError as error:
            raise ServiceError("loaded_store_replaced") from error


@dataclass(frozen=True)
class HostedWeave:
    """One root-authorized ledger, signer, and authenticated local API."""

    ledger: Ledger
    signer: EventSigner
    capabilities: Mapping[str, LocalCapability]
    clock: Clock
    runtime_id: str
    runtime_label: str
    communication: CommunicationStore | None = None
    router: RouteCoordinator | None = None
    scopes: ScopeResolver | None = None
    curator: CuratorCoordinator | None = None
    review: HumanReviewCoordinator | None = None
    species: SpeciesServiceContext | None = None
    sources: SourceServiceContext | None = None
    relationships: RelationshipServiceContext | None = None
    peer_context: PeerClientContext | None = None
    we_lane: WeConversation | None = None
    labels: LabelIndex | None = None
    messaging: MessagingServiceContext | None = None
    receiving: ReceivingServiceContext | None = None
    loaded_runtime: bytes | None = None
    loaded_application: bytes | None = None
    loaded_stores: Mapping[str, LoadedStoreBinding] = dataclass_field(
        default_factory=dict
    )
    visibility_status: Callable[[], Mapping[str, int | str | None]] | None = None
    # The runtime state root holding the durable publication pause (#629).
    publication_root: Path | None = None
    projection_observer: (
        Callable[[Mapping[str, Any], int], Mapping[str, Any]] | None
    ) = None
    projection_fence_verifier: FenceVerifier | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "loaded_stores", MappingProxyType(dict(self.loaded_stores))
        )
        if (
            re.fullmatch(r"dm:runtime:v1:[A-Za-z0-9_-]{43}", self.runtime_id) is None
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", self.runtime_label)
            is None
        ):
            raise ServiceError("invalid_runtime_identity")
        if self.ledger.authority.manifest.trust_mode != "root-bound":
            raise ServiceError("hosted_runtime_requires_root_authority")
        if not self.capabilities:
            raise ServiceError("runtime_requires_capability")
        seen_clients: set[tuple[str, str]] = set()
        for capability_id, capability in self.capabilities.items():
            if capability_id != capability.capability_id:
                raise ServiceError("capability_index_mismatch")
            if not set(capability.methods) <= SERVICE_METHODS and (
                self.messaging is None
                or not set(capability.methods) <= MESSAGING_METHODS
            ):
                raise ServiceError("unsupported_capability_method")
            marker = (capability.client_id, capability.capability_id)
            if marker in seen_clients:
                raise ServiceError("duplicate_capability")
            seen_clients.add(marker)
        if self.messaging is not None:
            self._messaging_context(startup=True)
        if self.receiving is not None:
            controller = self.capabilities.get(self.receiving.capability_id)
            if (
                controller is None
                or controller.client_id
                != f"client:host:{self.runtime_label}:receiving-controller"
                or set(controller.methods) != RECEIVING_CONTROL_METHODS
                or self.messaging is None
                or not self.receiving.channels
            ):
                raise ServiceError("reader_controller_binding_invalid")
            from .mailbox import tribe_group

            for channel_id, group in self.receiving.channels.items():
                # A mailbox serving the channel keeps the controlled group.
                served = self.messaging.channels.get(channel_id)
                delivered = self.messaging.deliveries.get(channel_id)
                if (
                    not isinstance(group, GroupMessaging)
                    or not group.controlled_readers
                    or tribe_group(served) is not group
                    or tribe_group(delivered) is not group
                    or channel_id != "tribe"
                ):
                    raise ServiceError("reader_controller_binding_invalid")
                group.validate(self)
        self.ledger.authority.validate_origin(
            self.ledger.local_origin, require_active=True
        )
        self.ledger.initialize()
        communication = self.communication
        if communication is None:
            communication = CommunicationStore(self.ledger, clock=self.clock)
            object.__setattr__(self, "communication", communication)
        elif communication.ledger is not self.ledger:
            raise ServiceError("communication_ledger_mismatch")
        # Runtime may supply its own store for the router before application
        # attach. Select an already migrated schema without authorizing migration.
        select_persisted_schema(communication, self.ledger)
        communication.initialize()
        if self.router is not None and self.router.store is not communication:
            raise ServiceError("route_store_mismatch")
        scopes = self.scopes
        if scopes is None:
            scopes = ScopeResolver(self.ledger, clock=self.clock, router=self.router)
            object.__setattr__(self, "scopes", scopes)
        elif scopes.ledger is not self.ledger or scopes.router is not self.router:
            raise ServiceError("scope_resolver_mismatch")
        curator = self.curator
        if curator is None:
            curator = CuratorCoordinator(self.ledger, self.clock)
            object.__setattr__(self, "curator", curator)
        elif curator.ledger is not self.ledger:
            raise ServiceError("curator_ledger_mismatch")
        curator.initialize()
        review = self.review
        if review is None:
            review = HumanReviewCoordinator(self.ledger, self.signer, self.clock)
            object.__setattr__(self, "review", review)
        elif review.ledger is not self.ledger or review.signer is not self.signer:
            raise ServiceError("review_coordinator_mismatch")
        if self.sources is not None:
            if self.sources.registry.ledger is not self.ledger:
                raise ServiceError("source_registry_ledger_mismatch")
            self.sources.registry.initialize()
        if self.relationships is not None:
            self.relationships.store.initialize()
        if self.peer_context is not None and (
            self.peer_context.authority.manifest.digest
            != self.ledger.authority.manifest.digest
            or dict(self.peer_context.local_origin) != self.origin
        ):
            raise ServiceError("peer_context_mismatch")

    @property
    def origin(self) -> dict[str, str]:
        return copy.deepcopy(self.ledger.local_origin)

    @property
    def runtime_identity(self) -> dict[str, str]:
        return {
            "runtime_id": self.runtime_id,
            "runtime_label": self.runtime_label,
        }

    def _response(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return create_response(*args, runtime=self.runtime_identity, **kwargs)

    def handle(self, value: Any) -> dict[str, Any]:
        """Authenticate, journal, dispatch, and return one exact response."""

        create_response = self._response
        if not isinstance(value, Mapping):
            raise LocalApiError("authentication_failed")
        capability_id = value.get("capability_id")
        capability = (
            self.capabilities.get(capability_id)
            if isinstance(capability_id, str)
            else None
        )
        if capability is None:
            raise LocalApiError("authentication_failed")
        now = self.clock()
        request, digest = authenticate_request(
            value, capability, now_ms=now, allow_stale=True
        )
        client_id = capability.client_id
        request_id = request["request_id"]
        method = request["method"]
        if (
            method == "runtime.status"
            and request["params"] == {"view": "receiving"}
            and "scope.me" not in capability.methods
        ):
            # This view also discloses current identity/body admission. It
            # composes existing grants; runtime.status alone cannot grant it.
            raise LocalApiError("authentication_failed")
        try:
            for binding in self.loaded_stores.values():
                binding.verify()
        except ServiceError as error:
            # Refuse before opening/reinitializing any replaced journal. This
            # current refusal does not claim that an earlier request had no effect.
            return create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=now,
                error={"code": error.code, "retryable": False},
            )
        if method == "runtime.reader-selection" and (
            capability.client_id
            != f"client:host:{self.runtime_label}:receiving-controller"
            or set(capability.methods) != RECEIVING_CONTROL_METHODS
            or (
                self.receiving is not None
                and capability.capability_id != self.receiving.capability_id
            )
        ):
            raise LocalApiError("authentication_failed")
        if method in PUBLICATION_CONTROL_METHODS and (
            capability.client_id
            != f"client:host:{self.runtime_label}:publication-controller"
            or set(capability.methods) != PUBLICATION_CONTROL_METHODS
        ):
            raise LocalApiError("authentication_failed")
        if method in MESSAGING_METHODS:
            guard = None if self.messaging is None else self.messaging.capability_guard
            if (
                guard is None
                and capability.descriptor["schema"] == "dm.local.capability/v2"
            ):
                raise LocalApiError("authentication_failed")
            if guard is not None:
                try:
                    guard(capability)
                except Exception:
                    raise LocalApiError("authentication_failed") from None
        if now - request[
            "issued_at_ms"
        ] > MAX_CLOCK_SKEW_MS and not self.ledger.rpc_request_matches(
            client_id=client_id,
            request_id=request_id,
            request_hash=digest,
            method=method,
        ):
            raise LocalApiError("authentication_failed")
        try:
            cached = self.ledger.begin_rpc(
                client_id=client_id,
                request_id=request_id,
                request_hash=digest,
                method=method,
            )
        except LedgerEquivocationError:
            return create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "request_conflict", "retryable": False},
            )
        if cached is not None:
            cached_server = cached.get("server")
            if not isinstance(cached_server, Mapping) or any(
                cached_server.get(field) != self.origin[field]
                for field in ("body_ref", "embodiment_id", "principal_id")
            ):
                raise LocalApiError("invalid_local_response")
            try:
                self.ledger.authority.validate_origin(cached_server)
            except WeaveProtocolError as exception:
                raise LocalApiError("invalid_local_response") from exception
            verified = verify_response(
                cached,
                capability,
                expected_request_id=request_id,
                expected_request_hash=digest,
                expected_server=cached_server,
                expected_runtime=self.runtime_identity,
            )
            if method == "runtime.reader-selection" or (
                method == "runtime.status"
                and (
                    request["params"] == {"view": "receiving"}
                    or self.receiving is not None
                    or self.loaded_runtime is not None
                    or (
                        isinstance(verified.get("result"), Mapping)
                        and {"receiving", "loaded_runtime"} & verified["result"].keys()
                    )
                )
            ):
                return self._receiving_response(verified, request, capability)
            if method == "messaging.inbox":
                return self._messaging_response(verified, request, capability)
            if method == "source.diff" and verified["ok"]:
                return self._source_diff_response(verified, request, capability)
            if method in {"messaging.send", "messaging.delivery", "messaging.reply"}:
                # A previous RPC result never grants continuing send authority.
                # The application journal resumes only the exact admitted pair.
                try:
                    if (
                        verified["ok"]
                        and method != "messaging.delivery"
                        and request["params"].get("schema")
                        != "dm.mailbox.route-request/v1"
                    ):
                        self._messaging_delivery(
                            {
                                "channel_id": request["params"]["channel_id"],
                                "send_id": (
                                    request["params"]["original_send_id"]
                                    if request["params"].get("schema")
                                    == "dm.tribe.recovery-request/v1"
                                    else request["params"]["send_id"]
                                ),
                            },
                            client_id=client_id,
                        )
                    current = {
                        "messaging.send": self._messaging_send,
                        "messaging.reply": self._messaging_reply,
                        "messaging.delivery": self._messaging_delivery,
                    }[method](request["params"], client_id=client_id)
                    if verified["ok"] and current == verified["result"]:
                        return verified
                    return create_response(
                        capability,
                        request_id=request_id,
                        request_digest=digest,
                        server=self.origin,
                        completed_at_ms=self.clock(),
                        result=current,
                    )
                except ServiceError as exception:
                    return create_response(
                        capability,
                        request_id=request_id,
                        request_digest=digest,
                        server=self.origin,
                        completed_at_ms=self.clock(),
                        error={
                            "code": exception.code,
                            "retryable": exception.retryable,
                        },
                    )
            if method == "we.projection.receipt":
                # A retained RPC is history, not proof of a continuing effect.
                # Reconcile even a formerly unavailable observer using the same
                # original request; the ledger retains one canonical event.
                try:
                    result = self._projection_receipt(
                        request["params"],
                        client_id=client_id,
                        request_id=request_id,
                        request_hash=digest,
                    )
                    return create_response(
                        capability,
                        request_id=request_id,
                        request_digest=digest,
                        server=self.origin,
                        completed_at_ms=self.clock(),
                        result=result,
                    )
                except ServiceError as exception:
                    return create_response(
                        capability,
                        request_id=request_id,
                        request_digest=digest,
                        server=self.origin,
                        completed_at_ms=self.clock(),
                        error={
                            "code": exception.code,
                            "retryable": exception.retryable,
                        },
                    )
                except (SyncProtocolError, WeaveProtocolError):
                    return create_response(
                        capability,
                        request_id=request_id,
                        request_digest=digest,
                        server=self.origin,
                        completed_at_ms=self.clock(),
                        error={"code": "protocol_rejected", "retryable": False},
                    )
                except ProjectionError:
                    return create_response(
                        capability,
                        request_id=request_id,
                        request_digest=digest,
                        server=self.origin,
                        completed_at_ms=self.clock(),
                        error={"code": "projection_invalid", "retryable": False},
                    )
                except LedgerEquivocationError:
                    return create_response(
                        capability,
                        request_id=request_id,
                        request_digest=digest,
                        server=self.origin,
                        completed_at_ms=self.clock(),
                        error={"code": "durable_conflict", "retryable": False},
                    )
                except LedgerGapError:
                    return create_response(
                        capability,
                        request_id=request_id,
                        request_digest=digest,
                        server=self.origin,
                        completed_at_ms=self.clock(),
                        error={"code": "causal_gap", "retryable": True},
                    )
                except (LedgerError, LedgerStateError):
                    return create_response(
                        capability,
                        request_id=request_id,
                        request_digest=digest,
                        server=self.origin,
                        completed_at_ms=self.clock(),
                        error={"code": "runtime_unavailable", "retryable": True},
                    )
            if method == "curator.complete" and verified["ok"]:
                curator = self.curator
                result = verified["result"]
                if curator is None or not isinstance(result, Mapping):
                    raise LocalApiError("invalid_local_response")
                try:
                    curator.verify_result_truth(result)
                except CuratorError as exception:
                    return create_response(
                        capability,
                        request_id=request_id,
                        request_digest=digest,
                        server=self.origin,
                        completed_at_ms=self.clock(),
                        error={
                            "code": exception.code,
                            "retryable": exception.retryable,
                        },
                    )
            return verified
        try:
            result = self._dispatch(
                method,
                request["params"],
                client_id=client_id,
                request_id=request_id,
                request_hash=digest,
            )
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                result=result,
            )
            if (
                method == "messaging.inbox"
                and len(canonical_bytes(response)) > MAX_FRAME_BYTES
            ):
                raise ServiceError("messaging_page_too_large")
        except ServiceError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": exception.retryable},
            )
        except LedgerEquivocationError:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "durable_conflict", "retryable": False},
            )
        except LedgerGapError:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "causal_gap", "retryable": True},
            )
        except (SyncProtocolError, WeaveProtocolError):
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "protocol_rejected", "retryable": False},
            )
        except PeerTransportAmbiguous:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "peer_outcome_ambiguous", "retryable": True},
            )
        except PeerTransportError:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "peer_transport_rejected", "retryable": False},
            )
        except SealedDeliveryError:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "sealed_delivery_rejected", "retryable": False},
            )
        except ProjectionError:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "projection_invalid", "retryable": False},
            )
        except CommunicationError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": exception.retryable},
            )
        except RouteError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": exception.retryable},
            )
        except ScopeError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": exception.retryable},
            )
        except MemoryPolicyError:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "memory_artifact_rejected", "retryable": False},
            )
        except MemoryExecutionError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": str(exception), "retryable": False},
            )
        except CuratorError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": exception.retryable},
            )
        except HumanReviewError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": exception.retryable},
            )
        except SpeciesError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": exception.incomplete},
            )
        except SourceError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={
                    "code": exception.code,
                    "retryable": exception.retryable or exception.incomplete,
                },
            )
        except RelationshipError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": False},
            )
        except RelationshipStoreError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": False},
            )
        except WeLaneError as exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": str(exception), "retryable": False},
            )
        except (LedgerError, LedgerStateError):
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "runtime_unavailable", "retryable": True},
            )
        except Exception:
            response = create_response(
                capability,
                request_id=request_id,
                request_digest=digest,
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": "internal_error", "retryable": True},
            )
        stored = self.ledger.finish_rpc(
            client_id=client_id,
            request_id=request_id,
            request_hash=digest,
            method=method,
            response=response,
        )
        if method in OBSERVATION_RPC_RETENTION_METHODS:
            self._retain_observation_rpcs()
        verified = verify_response(
            stored,
            capability,
            expected_request_id=request_id,
            expected_request_hash=digest,
            expected_server=self.origin,
            expected_runtime=self.runtime_identity,
        )
        if method == "we.projection.receipt":
            # A concurrent finisher may retain an earlier outcome. Serve this
            # dispatch's actual observation; the original RPC remains history
            # and every later exact retry reconciles it again.
            return verify_response(
                response,
                capability,
                expected_request_id=request_id,
                expected_request_hash=digest,
                expected_server=self.origin,
                expected_runtime=self.runtime_identity,
            )
        if method == "messaging.inbox":
            # finish_rpc can select a concurrent finisher's earlier response.
            return self._messaging_response(verified, request, capability)
        if method == "source.diff" and verified["ok"]:
            return self._source_diff_response(verified, request, capability)
        if method == "runtime.reader-selection" or (
            method == "runtime.status"
            and (
                request["params"] == {"view": "receiving"}
                or self.receiving is not None
                or self.loaded_runtime is not None
                or (
                    isinstance(verified.get("result"), Mapping)
                    and {"receiving", "loaded_runtime"} & verified["result"].keys()
                )
            )
        ):
            return self._receiving_response(verified, request, capability)
        return verified

    def _source_diff_response(
        self,
        verified: dict[str, Any],
        request: Mapping[str, Any],
        capability: LocalCapability,
    ) -> dict[str, Any]:
        # A retained page is historical evidence, not a continuing read grant.
        # Revalidate content/authority without replacing bytes or extending TTL.
        def stable_page(value: Mapping[str, Any]) -> dict[str, Any]:
            page = dict(value)
            page.pop("bundle_hash", None)
            page.pop("expires_at_ms", None)
            continuation = page.get("continuation")
            if isinstance(continuation, Mapping):
                continuation = dict(continuation)
                continuation.pop("expires_at_ms", None)
                continuation.pop("token_hash", None)
                page["continuation"] = continuation
            return page

        try:
            previous = verified["result"]
            if (
                not isinstance(previous, Mapping)
                or type(previous.get("expires_at_ms")) is not int
                or previous["expires_at_ms"] < self.clock()
            ):
                raise ServiceError("source_diff_stale", retryable=True)
            current = self._dispatch(
                "source.diff",
                request["params"],
                client_id=capability.client_id,
                request_id=request["request_id"],
                request_hash=verified["request_hash"],
            )
            if stable_page(current) != stable_page(previous):
                raise ServiceError("source_diff_stale", retryable=True)
        except (SourceError, ServiceError) as exception:
            return self._response(
                capability,
                request_id=request["request_id"],
                request_digest=verified["request_hash"],
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": exception.retryable},
            )
        return verified

    def _receiving_response(
        self,
        verified: dict[str, Any],
        request: Mapping[str, Any],
        capability: LocalCapability,
    ) -> dict[str, Any]:
        # Historical success never grants current readiness. Reconcile the
        # exact process/head/request against the live physical-write fence.
        try:
            current = (
                self._dispatch(
                    "runtime.status",
                    request["params"],
                    client_id=capability.client_id,
                    request_id=request["request_id"],
                    request_hash=verified["request_hash"],
                )
                if request["method"] == "runtime.status"
                else self._reader_selection(
                    request["params"], request_hash=verified["request_hash"]
                )
            )
            if request["method"] == "runtime.status" and request["params"] == {
                "view": "receiving"
            }:
                # Report only this call's authenticated grant, never the union
                # of other clients or configured body capability labels.
                current["client_authority"] = {
                    "schema": "dm.runtime.client-authority/v1",
                    "coverage": "authenticated-client-granted-methods",
                    "methods": sorted(capability.methods),
                    "meaning": (
                        "Method permission only; not feature readiness, resource "
                        "access, model tools or device authority"
                    ),
                }
            if verified["ok"] and current == verified["result"]:
                return verified
            outcome = {"result": current}
        except ServiceError as exception:
            outcome = {
                "error": {"code": exception.code, "retryable": exception.retryable}
            }
        return self._response(
            capability,
            request_id=request["request_id"],
            request_digest=verified["request_hash"],
            server=self.origin,
            completed_at_ms=self.clock(),
            **outcome,
        )

    def _reader_selection(self, params: Any, *, request_hash: str) -> dict[str, Any]:
        from .mailbox import tribe_group

        for binding in self.loaded_stores.values():
            binding.verify()
        context = self.receiving
        if context is None:
            raise ServiceError("reader_controller_unavailable")
        if not isinstance(params, dict) or not isinstance(
            params.get("channel_id"), str
        ):
            raise ServiceError("reader_selection_invalid")
        group = context.channels.get(params["channel_id"])
        if group is None or self.messaging is None:
            raise ServiceError("reader_controller_binding_invalid")
        if (
            tribe_group(self.messaging.channels.get(params["channel_id"])) is not group
            or tribe_group(self.messaging.deliveries.get(params["channel_id"]))
            is not group
            or not group.controlled_readers
        ):
            raise ServiceError("reader_controller_binding_invalid")
        assert isinstance(group, GroupMessaging)
        try:
            group.validate(self)
            command = dict(params)
            expected_roster = command.pop("expected_roster_sha256", None)
            rows = command.get("readers")
            typed = command.get("schema") == READER_CONTROL_SCHEMA
            if typed and command.get("phase") == "select" and expected_roster is None:
                raise ServiceError("reader_roster_required")
            if "expected_roster_sha256" in params and (
                not isinstance(expected_roster, str)
                or re.fullmatch(r"[0-9a-f]{64}", expected_roster) is None
            ):
                raise ServiceError("reader_selection_invalid")
            return group.egress.select_readers(
                command,
                request_sha256=request_hash,
                # One bounded maintenance transaction includes roster validation and
                # durable reader recovery. Keep it below the owner RPC bound;
                # the command's earlier effect expiry remains authoritative.
                deadline_ns=time.monotonic_ns() + 10_000_000_000,
                selection_authorization=(
                    lambda: group.selection_authorization(
                        expected_roster, **({"readers": rows} if typed else {})
                    )
                )
                if expected_roster is not None and command.get("phase") == "select"
                else None,
                recovery_roster_sha256=expected_roster,
            )
        except ServiceError:
            raise
        except NativeEgressError as exception:
            code = str(exception)
            raise ServiceError(
                code,
                retryable=code
                in {"egress_attempt_deadline", "reader_recovery_persistence_uncertain"},
            ) from None
        except RelationshipStoreError as exception:
            cause = exception.__cause__
            retryable = isinstance(cause, sqlite3.Error) and getattr(
                cause, "sqlite_errorcode", 0
            ) & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
            raise ServiceError(
                "reader_roster_unavailable", retryable=retryable
            ) from None
        except ValueError as exception:
            if str(exception) in {"reader_roster_conflict", "reader_validity_conflict"}:
                raise ServiceError(str(exception)) from None
            raise ServiceError("reader_controller_binding_invalid") from None

    @staticmethod
    def _receiving_roster_status(group: GroupMessaging) -> dict[str, Any]:
        """An unavailable roster never hides the independent revocation head."""
        try:
            return group.receiving_roster_observation()
        except RelationshipStoreError as exception:
            cause = exception.__cause__
            retryable = isinstance(cause, sqlite3.Error) and getattr(
                cause, "sqlite_errorcode", 0
            ) & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
            return dict(
                schema="dm.runtime.tribe-roster-unavailable/v1",
                error="reader_roster_unavailable",
                retryable=retryable,
            )
        except RouteAmbiguous:
            raise ServiceError("reader_roster_invalid") from None
        except ValueError:
            return dict(
                schema="dm.runtime.tribe-roster-unavailable/v1",
                error="reader_roster_invalid",
                retryable=False,
            )

    def _retain_observation_rpcs(self) -> None:
        # Bounded housekeeping after the response is journaled; a busy or
        # failed batch leaves the rows for a later call and never changes it.
        try:
            self.ledger.prune_completed_rpc(
                methods=OBSERVATION_RPC_RETENTION_METHODS,
                completed_before_ms=max(0, self.clock() - OBSERVATION_RPC_RETENTION_MS),
                limit=OBSERVATION_RPC_PRUNE_BATCH,
            )
        except (LedgerError, sqlite3.OperationalError):
            return

    def _messaging_response(
        self,
        verified: dict[str, Any],
        request: Mapping[str, Any],
        capability: LocalCapability,
    ) -> dict[str, Any]:
        # The journal is evidence of a past response, not continuing disclosure
        # permission. Re-read signed content under today's exact policy even on
        # byte-identical retries; newer admissions may extend the cached prefix.
        try:
            current = self._messaging_inbox(
                request["params"], client_id=capability.client_id
            )
            if verified["ok"]:
                result = verified["result"]
                if (
                    not isinstance(result, Mapping)
                    or set(result) != {"channel_id", "items", "policy_hash"}
                    or result["channel_id"] != current["channel_id"]
                    or result["policy_hash"] != current["policy_hash"]
                    or not isinstance(result["items"], list)
                    or result["items"] != current["items"][: len(result["items"])]
                ):
                    raise ServiceError("messaging_rejected")
            if len(canonical_bytes(verified)) > MAX_FRAME_BYTES:
                raise ServiceError("messaging_page_too_large")
        except ServiceError as exception:
            return self._response(
                capability,
                request_id=request["request_id"],
                request_digest=verified["request_hash"],
                server=self.origin,
                completed_at_ms=self.clock(),
                error={"code": exception.code, "retryable": exception.retryable},
            )
        return verified

    def _messaging_context(self, *, startup: bool = False) -> MessagingServiceContext:
        try:
            context = self.messaging
            if (
                not isinstance(context, MessagingServiceContext)
                or not isinstance(context.channels, Mapping)
                or not isinstance(context.deliveries, Mapping)
                or not (context.channels or context.deliveries)
                or not isinstance(context.client_channels, Mapping)
            ):
                raise ValueError
            clients = set()
            for capability in self.capabilities.values():
                methods = set(capability.methods)
                if methods & MESSAGING_METHODS:
                    if not methods <= MESSAGING_METHODS:
                        raise ValueError
                    clients.add(capability.client_id)
            for client, assigned in context.client_channels.items():
                if (
                    client not in clients
                    or not isinstance(assigned, frozenset)
                    or not assigned
                    <= context.channels.keys() | context.deliveries.keys()
                ):
                    raise ValueError
            if startup and any(
                not context.client_channels.get(client) for client in clients
            ):
                raise ValueError
            member = self.ledger.authority.validate_origin(
                self.origin, require_active=True
            )
            for channel_id, channel in context.channels.items():
                if _tribe_delivery(channel):
                    if (
                        _MESSAGING_CHANNEL_ID.fullmatch(channel_id) is None
                        or context.deliveries.get(channel_id) is not channel
                    ):
                        raise ValueError
                    legacy = getattr(channel, "legacy", channel)
                    if isinstance(legacy, GroupMessaging):
                        legacy.validate(self)
                    continue
                if (
                    not isinstance(channel_id, str)
                    or _MESSAGING_CHANNEL_ID.fullmatch(channel_id) is None
                    or not isinstance(channel, MessagingChannel)
                ):
                    raise ValueError
                local = channel._local()
                if (
                    channel.local_being_ref != self.ledger.authority.manifest.being_ref
                    or local.authority.manifest.digest
                    != self.ledger.authority.manifest.digest
                    or local.credential_id != member["embodiment_credential_id"]
                    or local.authority.validate_origin(self.origin, require_active=True)
                    != member
                ):
                    raise ValueError
            for channel_id, delivery in context.deliveries.items():
                if _tribe_delivery(delivery):
                    if (
                        _MESSAGING_CHANNEL_ID.fullmatch(channel_id) is None
                        or context.channels.get(channel_id) is not delivery
                    ):
                        raise ValueError
                    legacy = getattr(delivery, "legacy", delivery)
                    if isinstance(legacy, GroupMessaging):
                        legacy.validate(self)
                    continue
                if (
                    not isinstance(channel_id, str)
                    or _MESSAGING_CHANNEL_ID.fullmatch(channel_id) is None
                    or not isinstance(delivery, MessagingDelivery)
                    or delivery.sender.ledger is not self.ledger
                    or delivery.sender.signer is not self.signer
                ):
                    raise ValueError
                delivery.sender._bind(self.clock())
            return context
        except Exception:
            raise ServiceError("messaging_rejected") from None

    def _messaging_guard(
        self,
        context: MessagingServiceContext,
        client_id: str,
        outgoing: str,
        incoming: str | None = None,
    ) -> Callable[[], None]:
        delivery = context.deliveries[outgoing]
        if isinstance(delivery, GroupMessaging) or _tribe_delivery(delivery):

            def authorize_group() -> None:
                current = self._messaging_context()
                assigned = current.client_channels.get(client_id, frozenset())
                if (
                    current is not context
                    or outgoing not in assigned
                    or current.deliveries.get(outgoing) is not delivery
                    or (incoming is not None and incoming != outgoing)
                ):
                    raise ServiceError("messaging_rejected")

            return authorize_group
        sender = delivery.sender
        binding = (
            sender.context,
            sender.custody,
            sender.outbox,
            delivery.providers,
            delivery.config_digest,
        )
        channel = None if incoming is None else context.channels[incoming]
        inbox = None if channel is None else channel.inbox

        def authorize() -> None:
            current = self._messaging_context()
            assigned = current.client_channels.get(client_id, frozenset())
            if (
                outgoing not in assigned
                or current.deliveries.get(outgoing) is not delivery
                or delivery.sender is not sender
                or binding
                != (
                    sender.context,
                    sender.custody,
                    sender.outbox,
                    delivery.providers,
                    delivery.config_digest,
                )
                or (
                    incoming is not None
                    and (
                        incoming not in assigned
                        or current.channels.get(incoming) is not channel
                        or channel is None
                        or channel.inbox is not inbox
                    )
                )
            ):
                raise ServiceError("messaging_rejected")

        return authorize

    def _tribe_membership(self) -> Any:
        """The steward-signed membership of a v4 tribe application, if served.

        A host whose mailbox composes the membership registry answers `/tribe`
        from it alone (specs/tribe-membership.md §4); other hosts keep the
        verified relationship snapshot.
        """
        messaging = self.messaging
        if messaging is None:
            return None
        from .mailbox import MailboxChannel
        from .scopes import TribeMembership

        for delivery in messaging.deliveries.values():
            if isinstance(delivery, MailboxChannel) and delivery.membership is not None:
                directory = delivery.mailbox.directory
                return TribeMembership(
                    registry=delivery.membership,
                    bodies=getattr(directory, "active_bodies", lambda being: ()),
                )
        return None

    def _messaging_delivery(self, params: Any, *, client_id: str) -> dict[str, Any]:
        value = _closed(params, {"channel_id", "send_id"})
        channel_id = value["channel_id"]
        if (
            not isinstance(channel_id, str)
            or _MESSAGING_CHANNEL_ID.fullmatch(channel_id) is None
        ):
            raise ServiceError("invalid_params")
        send_id = _uuid(value["send_id"])
        try:
            context = self._messaging_context()
            if channel_id not in context.client_channels.get(client_id, frozenset()):
                raise ValueError
            return context.deliveries[channel_id].inspect(
                client_id=client_id,
                send_id=send_id,
                response_channels=tuple(
                    channel
                    for name, channel in context.channels.items()
                    if name in context.client_channels.get(client_id, frozenset())
                    and isinstance(channel, MessagingChannel)
                ),
            )
        except Exception:
            raise ServiceError("messaging_rejected") from None

    def _messaging_route(self, params: Any, *, client_id: str) -> dict[str, Any]:
        """Carry one received tribe message to another body of this being.

        Served under the reply grant (`dm.mailbox.route-request/v1`): the
        integrating conversation forwards the original signed envelope to a
        sibling mailbox from the being's own signed bindings, or records a local
        handoff to a sibling body on this host (specs/tribe-membership.md §6).
        It is never a new tribe send and repeating it is idempotent.
        """
        value = _closed(params, {"schema", "channel_id", "message_id", "to"})
        channel_id = value["channel_id"]
        if (
            not isinstance(channel_id, str)
            or _MESSAGING_CHANNEL_ID.fullmatch(channel_id) is None
        ):
            raise ServiceError("invalid_params")
        message_id = _uuid(value["message_id"])
        to = _optional_text(value["to"], 320)
        if to is None:
            raise ServiceError("invalid_params")
        from .mailbox import MailboxChannel, MailboxError

        try:
            context = self._messaging_context()
            if channel_id not in context.client_channels.get(client_id, frozenset()):
                raise ValueError
            delivery = context.deliveries[channel_id]
            if not isinstance(delivery, MailboxChannel):
                raise ValueError
            self._messaging_guard(context, client_id, channel_id)()
            return delivery.route_within_being(message_id, to=to)
        except MailboxError as error:
            if error.code in _ROUTE_REFUSALS:
                raise ServiceError("messaging_" + error.code) from None
            raise ServiceError("messaging_rejected") from None
        except Exception:
            raise ServiceError("messaging_rejected") from None

    def _messaging_reply(self, params: Any, *, client_id: str) -> dict[str, Any]:
        """Application-correlated response, NOT the canonical direct-reply contract."""
        if (
            isinstance(params, Mapping)
            and params.get("schema") == "dm.mailbox.route-request/v1"
        ):
            return self._messaging_route(params, client_id=client_id)
        fields = {"channel_id", "send_id", "received_channel_id", "message_id", "text"}
        if isinstance(params, Mapping) and "effect_not_after_ms" in params:
            fields.add("effect_not_after_ms")
        if isinstance(params, Mapping) and "coordination" in params:
            fields.add("coordination")
        value = _closed(params, fields)
        bound: dict[str, Any] = (
            {"effect_not_after_ms": _uint(value["effect_not_after_ms"], minimum=1)}
            if "effect_not_after_ms" in value
            else {}
        )
        for field_name in ("channel_id", "received_channel_id"):
            if (
                not isinstance(value[field_name], str)
                or _MESSAGING_CHANNEL_ID.fullmatch(value[field_name]) is None
            ):
                raise ServiceError("invalid_params")
        send_id, message_id = _uuid(value["send_id"]), _uuid(value["message_id"])
        text = _optional_text(value["text"], 16_384)
        if text is None:
            raise ServiceError("invalid_params")
        try:
            context = self._messaging_context()
            if not {
                value["channel_id"],
                value["received_channel_id"],
            } <= context.client_channels.get(client_id, frozenset()):
                raise ValueError
            incoming = context.channels[value["received_channel_id"]]
            delivery = context.deliveries[value["channel_id"]]
            if "coordination" in value:
                if not _tribe_delivery(delivery):
                    raise ValueError("coordination_requires_tribe")
                from .execution_instruction import coordination_metadata

                bound["coordination"] = coordination_metadata(value["coordination"])
            if bound and not _tribe_delivery(delivery):
                raise ValueError("bounded_authoring_requires_tribe")
            if isinstance(delivery, MessagingDelivery) and not isinstance(
                incoming, MessagingChannel
            ):
                raise ValueError
            received = incoming.message(message_id)
            return delivery.send(
                client_id=client_id,
                send_id=send_id,
                thread_id=received["payload"]["intent"]["thread_id"],
                text=text,
                response_to=(cast(MessagingChannel, incoming), message_id),
                authorize=self._messaging_guard(
                    context,
                    client_id,
                    value["channel_id"],
                    value["received_channel_id"],
                ),
                **bound,
            )
        except LedgerAuthoringExpired:
            raise ServiceError("messaging_authoring_authority_expired") from None
        except ValueError as error:
            if str(error) in _REPLY_AUDIENCE_REFUSALS:
                # The parent's audience could not be kept exactly: nothing sent.
                raise ServiceError("messaging_reply_audience_unresolved") from None
            raise ServiceError("messaging_rejected") from None
        except Exception:
            raise ServiceError("messaging_rejected") from None

    def _messaging_send(self, params: Any, *, client_id: str) -> dict[str, Any]:
        if isinstance(params, Mapping) and "schema" in params:
            value = _closed(
                params, {"schema", "channel_id", "original_send_id", "recovery_id"}
            )
            if value["schema"] != "dm.tribe.recovery-request/v1":
                raise ServiceError("invalid_params")
            channel_id = value["channel_id"]
            if (
                not isinstance(channel_id, str)
                or _MESSAGING_CHANNEL_ID.fullmatch(channel_id) is None
            ):
                raise ServiceError("invalid_params")
            original_id, recovery_id = (
                _uuid(value["original_send_id"]),
                _uuid(value["recovery_id"]),
            )
            try:
                context = self._messaging_context()
                if channel_id not in context.client_channels.get(
                    client_id, frozenset()
                ):
                    raise ValueError
                delivery = context.deliveries[channel_id]
                if not isinstance(delivery, GroupMessaging):
                    raise ValueError("tribe_recovery_channel_required")
                return delivery.recover(
                    client_id=client_id,
                    original_send_id=original_id,
                    recovery_id=recovery_id,
                    authorize=self._messaging_guard(context, client_id, channel_id),
                )
            except Exception:
                raise ServiceError("messaging_rejected") from None
        fields = {"channel_id", "send_id", "thread_id", "text"}
        if isinstance(params, Mapping) and "effect_not_after_ms" in params:
            fields.add("effect_not_after_ms")
        if isinstance(params, Mapping) and "destination" in params:
            fields.add("destination")
        if isinstance(params, Mapping) and "coordination" in params:
            fields.add("coordination")
        value = _closed(params, fields)
        bound: dict[str, Any] = (
            {"effect_not_after_ms": _uint(value["effect_not_after_ms"], minimum=1)}
            if "effect_not_after_ms" in value
            else {}
        )
        channel_id = value["channel_id"]
        if (
            not isinstance(channel_id, str)
            or _MESSAGING_CHANNEL_ID.fullmatch(channel_id) is None
        ):
            raise ServiceError("invalid_params")
        send_id, thread_id = _uuid(value["send_id"]), _uuid(value["thread_id"])
        text = _optional_text(value["text"], 16_384)
        if text is None:
            raise ServiceError("invalid_params")
        try:
            context = self._messaging_context()
            if channel_id not in context.client_channels.get(client_id, frozenset()):
                raise ValueError
            delivery = context.deliveries[channel_id]
            if "coordination" in value:
                if not _tribe_delivery(delivery):
                    raise ValueError("coordination_requires_tribe")
                from .execution_instruction import coordination_metadata

                bound["coordination"] = coordination_metadata(value["coordination"])
            if bound and not _tribe_delivery(delivery):
                raise ValueError("bounded_authoring_requires_tribe")
            directed: dict[str, Any] = {}
            if "destination" in value:
                if not _tribe_delivery(delivery):
                    raise ValueError("tribe_direct_channel_required")
                from .tribe_conversation import direct_destination

                directed["destination"] = direct_destination(value["destination"])
            return delivery.send(
                client_id=client_id,
                send_id=send_id,
                thread_id=thread_id,
                text=text,
                authorize=self._messaging_guard(context, client_id, channel_id),
                **directed,
                **bound,
            )
        except LedgerAuthoringExpired:
            raise ServiceError("messaging_authoring_authority_expired") from None
        except Exception:
            raise ServiceError("messaging_rejected") from None

    def _messaging_inbox(self, params: Any, *, client_id: str) -> dict[str, Any]:
        fields = {"channel_id", "after", "limit"}
        if isinstance(params, Mapping) and "thread_id" in params:
            fields.add("thread_id")
        value = _closed(params, fields)
        thread_id = _uuid(value["thread_id"]) if "thread_id" in value else None
        channel_id = value["channel_id"]
        if (
            not isinstance(channel_id, str)
            or _MESSAGING_CHANNEL_ID.fullmatch(channel_id) is None
        ):
            raise ServiceError("invalid_params")
        after = _uint(value["after"])
        limit = _uint(value["limit"], minimum=1, maximum=100)
        try:
            context = self._messaging_context()
            if channel_id not in context.client_channels.get(client_id, frozenset()):
                raise ServiceError("messaging_rejected")
            channel = context.channels[channel_id]
            policy_hash = channel._policy_hash(self.clock())
            inbox = channel.inbox
            items = channel.page(
                after=after,
                limit=limit,
                **({"thread_id": thread_id} if thread_id is not None else {}),
            )
            current = self._messaging_context()
            if (
                channel_id not in current.client_channels.get(client_id, frozenset())
                or current.channels.get(channel_id) is not channel
                or channel.inbox is not inbox
                or channel._policy_hash(self.clock()) != policy_hash
            ):
                raise ServiceError("messaging_rejected")
            return {
                "channel_id": channel_id,
                "items": items,
                "policy_hash": policy_hash,
            }
        except Exception:
            # This owner-local boundary never serializes custody/store exceptions.
            raise ServiceError("messaging_rejected") from None

    def _publication_control(
        self, method: str, params: Any, *, client_id: str
    ) -> dict[str, Any]:
        from . import publication_control as control_module

        if self.publication_root is None:
            raise ServiceError("publication_control_unavailable")
        control = control_module.control_for(self.publication_root)
        views = control_module.served_views(self.publication_root)
        try:
            if method == "publication.status":
                value = _closed(params, {"resource"})
                return control_module.observe(control, views, value["resource"])
            if method == "publication.pause":
                value = _closed(params, {"resource", "cutover_id"})
                return control_module.pause(
                    control, views, value["resource"], value["cutover_id"], client_id
                )
            if method == "publication.resume":
                value = _closed(
                    params, {"resource", "cutover_id", "expected_observation_sha256"}
                )
                return control_module.resume(
                    control,
                    views,
                    value["resource"],
                    value["cutover_id"],
                    value["expected_observation_sha256"],
                )
            fields = {"resource", "cutover_id", "producer", "group"}
            value = _closed(
                params,
                fields | {"window_ms"}
                if isinstance(params, Mapping) and "window_ms" in params
                else fields,
            )
            return control_module.reconcile(
                control,
                views,
                value["resource"],
                value["cutover_id"],
                producer=value["producer"],
                group=value["group"],
                window_ms=value.get(
                    "window_ms", control_module.MAX_COMPLETION_WINDOW_MS
                ),
            )
        except control_module.PublicationControlError as error:
            raise ServiceError(str(error)) from None

    def _dispatch(
        self,
        method: str,
        params: Any,
        *,
        client_id: str,
        request_id: str,
        request_hash: str,
    ) -> dict[str, Any]:
        if method == "runtime.reader-selection":
            return self._reader_selection(params, request_hash=request_hash)
        if method in PUBLICATION_CONTROL_METHODS:
            return self._publication_control(method, params, client_id=client_id)
        if method == "messaging.inbox":
            return self._messaging_inbox(params, client_id=client_id)
        if method == "messaging.send":
            return self._messaging_send(params, client_id=client_id)
        if method == "messaging.delivery":
            return self._messaging_delivery(params, client_id=client_id)
        if method == "messaging.reply":
            return self._messaging_reply(params, client_id=client_id)
        communication = self.communication
        if communication is None:  # established in __post_init__
            raise ServiceError("communication_unavailable")
        scopes = self.scopes
        if scopes is None:  # established in __post_init__
            raise ServiceError("scope_resolver_absent")
        if method == "scope.me":
            if params == {"view": "surface"}:
                return scopes.surface()
            if params == {"view": "realm"}:
                return scopes.realm()
            _closed(params, set())
            return scopes.me()
        if method == "scope.we":
            _closed(params, set())
            return scopes.we()
        if method == "scope.we.diff":
            _closed(params, set())
            return scopes.diff()
        if method == "scope.we.sync-plan":
            value = _closed(params, {"limit", "request_id"})
            return scopes.sync_plan(
                request_id=_uuid(value["request_id"]),
                limit=_uint(value["limit"], minimum=1, maximum=256),
            )
        if method == "scope.tribe":
            value = _closed(params, {"tribe_ref"})
            tribe_ref = _optional_text(value["tribe_ref"], 256)
            if tribe_ref is None:
                raise ServiceError("invalid_params")
            return scopes.tribe(
                tribe_ref=tribe_ref, membership=self._tribe_membership()
            )
        if method == "scope.resolve":
            if params.get("view") == "discovery":
                value = _closed(params, {"request_id", "scope", "tribe_ref", "view"})
                if value["tribe_ref"] is not None or not isinstance(
                    value["scope"], str
                ):
                    raise ServiceError("invalid_params")
                return scopes.discovery(
                    scope=value["scope"], request_id=_uuid(value["request_id"])
                )
            value = _closed(params, {"request_id", "scope", "tribe_ref"})
            scope = _optional_text(value["scope"], 32)
            tribe_ref = _optional_text(value["tribe_ref"], 256)
            if scope is None:
                raise ServiceError("invalid_params")
            return scopes.resolution(
                scope=scope,
                request_id=_uuid(value["request_id"]),
                tribe_ref=tribe_ref,
                membership=self._tribe_membership() if scope == "/tribe" else None,
            )
        if method in RELATIONSHIP_METHODS:
            relationships = self.relationships
            if relationships is None:
                raise ServiceError("relationship_runtime_unavailable")
            store = relationships.store
            if method == "relationship.event.ingest":
                value = _closed(params, {"event"})
                if not isinstance(value["event"], Mapping):
                    raise ServiceError("invalid_params")
                event = store.ingest(value["event"])
                return {
                    "schema": "dm.relationship.ingest-result/v1",
                    "event": event,
                    "cursor": store.cursor(),
                }
            if method == "relationship.cursor":
                _closed(params, set())
                return store.cursor()
            if method in {"relationship.status", "relationship.snapshot"}:
                fields = (
                    {"at_ms"}
                    if method == "relationship.status"
                    else {"at_ms", "tribe_ref"}
                )
                value = _closed(params, fields)
                at_ms = (
                    self.clock() if value["at_ms"] is None else _uint(value["at_ms"])
                )
                view = store.view(
                    at_ms=at_ms,
                    card_verifier=relationships.card_verifier,
                )
                if method == "relationship.status":
                    return {
                        "schema": "dm.relationship.status/v1",
                        "cursor": store.cursor(),
                        "history": view.report(),
                    }
                tribe_ref = _optional_text(value["tribe_ref"], 256)
                if tribe_ref is None:
                    raise ServiceError("invalid_params")
                return copy.deepcopy(dict(view.snapshot(tribe_ref).value))
            if method == "relationship.disclose":
                value = _closed(
                    params,
                    {
                        "at_ms",
                        "classification",
                        "operation",
                        "requester_being_ref",
                        "resource_ref",
                    },
                )
                at_ms = (
                    self.clock() if value["at_ms"] is None else _uint(value["at_ms"])
                )
                text_fields = {
                    field: _optional_text(value[field], 256)
                    for field in (
                        "classification",
                        "operation",
                        "requester_being_ref",
                        "resource_ref",
                    )
                }
                if any(item is None for item in text_fields.values()):
                    raise ServiceError("invalid_params")
                return store.view(
                    at_ms=at_ms,
                    card_verifier=relationships.card_verifier,
                ).disclosure(
                    requester_being_ref=cast(str, text_fields["requester_being_ref"]),
                    resource_ref=cast(str, text_fields["resource_ref"]),
                    operation=cast(str, text_fields["operation"]),
                    classification=cast(str, text_fields["classification"]),
                )
            kind = RELATIONSHIP_METHOD_KINDS[method]
            value = _closed(params, {"payload"})
            if not isinstance(value["payload"], Mapping):
                raise ServiceError("invalid_params")
            local_being_ref = self.ledger.authority.manifest.being_ref
            payload = validate_relationship_event_payload(
                kind,
                value["payload"],
                author_being_ref=local_being_ref,
                causal_parents=(),
            )
            # specs/tribe-conversation.md §6: V0 admits exactly one active tribe
            # per being. Enforced here, at authoring, and deliberately not at
            # resolution: a founded tribe can never be terminated, because the
            # original founder's membership is unconditionally active and there is
            # no dissolution event kind. Refusing at resolution time would therefore
            # permanently brick every tribe of a being that founded a second one
            # before this rule existed -- the real one included -- with no supported
            # repair. Forward-only refusal leaves legacy tribes resolvable by the
            # explicit tribe_ref that every artifact already carries.
            if method in _SINGLE_ACTIVE_TRIBE_METHODS and blocking_active_tribes(
                store.view(
                    at_ms=self.clock(),
                    card_verifier=relationships.card_verifier,
                ),
                local_being_ref,
                tribe_ref=None if method == "tribe.declare" else payload["tribe_ref"],
            ):
                raise ServiceError("tribe_single_active_tribe_violated")
            if method == "relationship.grant.revoke" and payload["action"] != "revoke":
                raise ServiceError("invalid_params")
            if (
                method == "relationship.grant.relinquish"
                and payload["action"] != "relinquish"
            ):
                raise ServiceError("invalid_params")

            def append_relationship() -> dict[str, Any]:
                return self.ledger.append_local_idempotent(
                    client_id=client_id,
                    request_id=request_id,
                    request_hash=request_hash,
                    kind=kind,
                    subject=relationship_event_subject(kind, payload),
                    payload=payload,
                    signer=self.signer,
                    sensitivity="shareable",
                    occurred_at_ms=relationship_event_occurred_at(kind, payload),
                )

            if method == "relationship.card.publish":
                try:
                    event = store.publish_card(
                        payload,
                        at_ms=self.clock(),
                        card_verifier=relationships.card_verifier,
                        already_authored=lambda: (
                            self.ledger.local_operation_event(client_id, request_id)
                            is not None
                        ),
                        append=append_relationship,
                    )
                except LedgerStateError as exception:
                    if str(exception) != "relationship_card_revision_conflict":
                        raise
                    raise ServiceError(str(exception)) from None
            else:
                event = append_relationship()
                store.ingest(event)
            return {
                "schema": "dm.relationship.mutation-result/v1",
                "event": event,
                "cursor": store.cursor(),
            }
        if method.startswith("source."):
            sources = self.sources
            if sources is None:
                raise ServiceError("source_runtime_unavailable")
            registry = sources.registry
            if method == "source.content.put":
                value = _closed(params, {"data", "media_type"})
                data = value["data"]
                media_type = value["media_type"]
                if not isinstance(data, str) or not isinstance(media_type, str):
                    raise ServiceError("invalid_params")
                try:
                    raw = unb64url(data)
                except CanonicalError as exception:
                    raise ServiceError("invalid_params") from exception
                return registry.cas.put(raw, media_type)
            if method in {
                "source.claim",
                "source.assess",
                "source.publication.append",
                "source.import.decide",
            }:
                value = _closed(params, {"payload"})
                payload = value["payload"]
                if not isinstance(payload, Mapping):
                    raise ServiceError("invalid_params")
                if method == "source.claim":
                    return registry.append_claim(payload, signer=self.signer)
                if method == "source.assess":
                    return registry.append_assessment(payload, signer=self.signer)
                if method == "source.publication.append":
                    return registry.append_publication(payload, signer=self.signer)
                return registry.append_import_decision(payload, signer=self.signer)
            if method == "source.status":
                if params.get("view") == "known":
                    value = _closed(
                        params, {"view", "limit", "after", "expected_snapshot"}
                    )
                    return registry.known_sources(
                        limit=value["limit"],
                        after=value["after"],
                        expected_snapshot=value["expected_snapshot"],
                    )
                value = _closed(params, {"selector"})
                selector = value["selector"]
                if not isinstance(selector, Mapping):
                    raise ServiceError("invalid_params")
                return registry.status(selector)
            if method == "source.cursor.create":
                value = _closed(params, {"selector"})
                selector = value["selector"]
                if not isinstance(selector, Mapping):
                    raise ServiceError("invalid_params")
                created = registry.create_cursor(selector, signer=self.signer)
                return {
                    **created,
                    "envelope": registry.cursor_envelope(created["event"]),
                }
            if method == "source.diff":
                value = _closed(
                    params,
                    {
                        "continuation",
                        "max_bytes",
                        "max_items",
                        "request_event_id",
                        "requester_cursor",
                        "requester_me_id",
                        "selector",
                        *(
                            {"closure_mode"}
                            if isinstance(params, Mapping) and "closure_mode" in params
                            else set()
                        ),
                    },
                )
                for field in ("selector", "requester_cursor"):
                    if not isinstance(value[field], Mapping):
                        raise ServiceError("invalid_params")
                continuation = value["continuation"]
                if continuation is not None and not isinstance(continuation, Mapping):
                    raise ServiceError("invalid_params")
                requester = _optional_text(value["requester_me_id"], 240)
                if requester is None:
                    raise ServiceError("invalid_params")
                closure_mode = value.get("closure_mode", "full-origin-v0")
                if not isinstance(closure_mode, str):
                    raise ServiceError("invalid_params")
                return registry.diff(
                    selector=value["selector"],
                    request_event_id=_uuid(value["request_event_id"]),
                    requester_me_id=requester,
                    requester_cursor=value["requester_cursor"],
                    max_items=_uint(value["max_items"], minimum=1, maximum=4096),
                    max_bytes=_uint(value["max_bytes"], minimum=1, maximum=268_435_456),
                    continuation=continuation,
                    closure_mode=closure_mode,
                )
            if method == "source.incoming":
                value = _closed(params, {"bundle"})
                if not isinstance(value["bundle"], Mapping):
                    raise ServiceError("invalid_params")
                return registry.incoming(value["bundle"])
            if method == "source.pull":
                value = _closed(params, {"bundle", "operation_id", "preview"})
                if not isinstance(value["bundle"], Mapping) or not isinstance(
                    value["preview"], Mapping
                ):
                    raise ServiceError("invalid_params")
                return registry.pull(
                    operation_id=_uuid(value["operation_id"]),
                    bundle=value["bundle"],
                    preview=value["preview"],
                    signer=self.signer,
                )
            if method == "source.promote":
                value = _closed(
                    params,
                    {
                        "evidence_snapshot_ref",
                        "policy_ref",
                        "publication_id",
                    },
                )
                if not isinstance(value["policy_ref"], Mapping) or not isinstance(
                    value["evidence_snapshot_ref"], Mapping
                ):
                    raise ServiceError("invalid_params")
                publication_identifier = _optional_text(value["publication_id"], 160)
                if publication_identifier is None:
                    raise ServiceError("invalid_params")
                return registry.promote(
                    publication_identifier=publication_identifier,
                    policy_ref=value["policy_ref"],
                    evidence_snapshot_ref=value["evidence_snapshot_ref"],
                    signer=self.signer,
                )
            if method == "source.projection":
                value = _closed(params, {"publication_id"})
                publication_identifier = _optional_text(value["publication_id"], 160)
                if publication_identifier is None:
                    raise ServiceError("invalid_params")
                return registry.promotion_projection(publication_identifier)
            raise ServiceError("unsupported_method")
        if method.startswith("species."):
            species = self.species
            if species is None:
                raise ServiceError("species_runtime_unavailable")
            if method == "species.genesis.ingest":
                value = _closed(params, {"artifact"})
                artifact = value["artifact"]
                if not isinstance(artifact, Mapping):
                    raise ServiceError("invalid_params")
                return species.registry.ingest_genesis(artifact)
            if method == "species.release.ingest":
                value = _closed(params, {"artifact"})
                artifact = value["artifact"]
                if not isinstance(artifact, Mapping):
                    raise ServiceError("invalid_params")
                ingested = species.registry.ingest_release(artifact)
                if (
                    ingested["state"] == "quarantined"
                    and ingested["species_id"] == species.species_id
                    and species.pointer_path.exists()
                ):
                    snapshot = species.registry.incoming(
                        subject_me_id=self.ledger.authority.manifest.being_ref,
                        species_id=species.species_id,
                        enrollment_release_id=species.enrollment_release_id,
                        local_policy_ref=species.local_policy_ref,
                    )
                    core = snapshot["snapshot_core"]
                    if core["effective_applied_release"] is not None and any(
                        item["kind"] == "release-position"
                        for item in core["conflict_refs"]
                    ):
                        application_head = core["application_head"]
                        if application_head is None:
                            raise SpeciesError(
                                "species_release_fork_without_application"
                            )
                        rollback_operation = str(
                            uuid.uuid5(
                                uuid.NAMESPACE_URL,
                                "daimon/species-release-fork-rollback/v0\x00"
                                + self.ledger.authority.manifest.being_ref
                                + "\x00"
                                + ingested["artifact_id"]
                                + "\x00"
                                + application_head["event_id"],
                            )
                        )
                        fork_capability_hash = b64url(
                            hashlib.sha256(
                                canonical_bytes(sorted(self.capabilities))
                            ).digest()
                        )

                        def append_release_fork_rollback(
                            payload: Mapping[str, Any],
                        ) -> Mapping[str, Any]:
                            previous = payload["previous_application"]
                            causal = [] if previous is None else [previous["event_id"]]
                            return self.ledger.append_local(
                                kind=APPLICATION_EVENT_KIND,
                                subject=self.ledger.authority.manifest.being_ref,
                                payload=payload,
                                signer=self.signer,
                                sensitivity="private",
                                causal_parents=causal,
                                occurred_at_ms=payload["applied_at_ms"],
                                event_id=str(
                                    uuid.uuid5(
                                        uuid.UUID(rollback_operation),
                                        APPLICATION_EVENT_KIND,
                                    )
                                ),
                            )

                        ingested["rollback"] = species.registry.rollback(
                            operation_id=rollback_operation,
                            snapshot=snapshot,
                            local_policy_ref=species.local_policy_ref,
                            capability_grant_set_hash=fork_capability_hash,
                            pointer_path=species.pointer_path,
                            applied_at_ms=self.clock(),
                            reason="release-fork",
                            append_event=append_release_fork_rollback,
                        )
                return ingested
            if method == "species.incoming":
                value = _closed(
                    params,
                    {
                        "expected_occupied_positions_hash",
                        "page_index",
                        "selected_candidate_id",
                    },
                )
                return species.registry.incoming(
                    subject_me_id=self.ledger.authority.manifest.being_ref,
                    species_id=species.species_id,
                    enrollment_release_id=species.enrollment_release_id,
                    selected_candidate_id=_optional_text(
                        value["selected_candidate_id"], 160
                    ),
                    local_policy_ref=species.local_policy_ref,
                    page_index=_uint(value["page_index"]),
                    expected_occupied_positions_hash=_optional_text(
                        value["expected_occupied_positions_hash"], 43
                    ),
                )
            if method == "species.apply":
                value = _closed(params, {"operation_id", "snapshot"})
                snapshot = value["snapshot"]
                if not isinstance(snapshot, Mapping):
                    raise ServiceError("invalid_params")
                operation_id = _uuid(value["operation_id"])
                apply_capability_digest = hashlib.sha256(
                    canonical_bytes(sorted(self.capabilities))
                ).digest()

                def append_application(
                    payload: Mapping[str, Any],
                ) -> Mapping[str, Any]:
                    previous = payload["previous_application"]
                    causal = [] if previous is None else [previous["event_id"]]
                    event_id = str(
                        uuid.uuid5(uuid.UUID(operation_id), APPLICATION_EVENT_KIND)
                    )
                    return self.ledger.append_local(
                        kind=APPLICATION_EVENT_KIND,
                        subject=self.ledger.authority.manifest.being_ref,
                        payload=payload,
                        signer=self.signer,
                        sensitivity="private",
                        causal_parents=causal,
                        occurred_at_ms=payload["applied_at_ms"],
                        event_id=event_id,
                    )

                return species.registry.apply(
                    operation_id=operation_id,
                    snapshot=snapshot,
                    local_policy_ref=species.local_policy_ref,
                    capability_grant_set_hash=b64url(apply_capability_digest),
                    pointer_path=species.pointer_path,
                    applied_at_ms=self.clock(),
                    append_event=append_application,
                )
            if method == "species.rollback":
                value = _closed(params, {"operation_id", "reason", "snapshot"})
                snapshot = value["snapshot"]
                reason = value["reason"]
                if not isinstance(snapshot, Mapping) or reason not in {
                    "release-fork",
                    "runtime-failure",
                }:
                    raise ServiceError("invalid_params")
                operation_id = _uuid(value["operation_id"])
                rollback_capability_digest = hashlib.sha256(
                    canonical_bytes(sorted(self.capabilities))
                ).digest()

                def append_rollback(
                    payload: Mapping[str, Any],
                ) -> Mapping[str, Any]:
                    previous = payload["previous_application"]
                    causal = [] if previous is None else [previous["event_id"]]
                    event_id = str(
                        uuid.uuid5(uuid.UUID(operation_id), APPLICATION_EVENT_KIND)
                    )
                    return self.ledger.append_local(
                        kind=APPLICATION_EVENT_KIND,
                        subject=self.ledger.authority.manifest.being_ref,
                        payload=payload,
                        signer=self.signer,
                        sensitivity="private",
                        causal_parents=causal,
                        occurred_at_ms=payload["applied_at_ms"],
                        event_id=event_id,
                    )

                return species.registry.rollback(
                    operation_id=operation_id,
                    snapshot=snapshot,
                    local_policy_ref=species.local_policy_ref,
                    capability_grant_set_hash=b64url(rollback_capability_digest),
                    pointer_path=species.pointer_path,
                    applied_at_ms=self.clock(),
                    reason=reason,
                    append_event=append_rollback,
                )
        if method == "review.authorize":
            value = _closed(params, {"authorization"})
            if not isinstance(value["authorization"], Mapping):
                raise ServiceError("invalid_params")
            if self.review is None:
                raise ServiceError("review_unavailable")
            return self.review.authorize(
                value["authorization"],
                client_id=client_id,
                request_id=request_id,
            )
        if method == "review.revoke":
            value = _closed(params, {"authorization_id", "reason"})
            authorization_id = _optional_text(value["authorization_id"], 160)
            reason = _optional_text(value["reason"], 256)
            if authorization_id is None or reason is None:
                raise ServiceError("invalid_params")
            if self.review is None:
                raise ServiceError("review_unavailable")
            return self.review.revoke(
                authorization_id,
                reason=reason,
                client_id=client_id,
                request_id=request_id,
            )
        if method == "review.request":
            value = _closed(params, {"request"})
            if not isinstance(value["request"], Mapping):
                raise ServiceError("invalid_params")
            if self.review is None:
                raise ServiceError("review_unavailable")
            return self.review.request_review(
                value["request"],
                client_id=client_id,
                request_id=request_id,
            )
        if method == "review.queue":
            value = _closed(
                params,
                {"access_proof", "after", "authorization_id", "limit"},
            )
            if not isinstance(value["access_proof"], Mapping):
                raise ServiceError("invalid_params")
            authorization_id = _optional_text(value["authorization_id"], 160)
            after = _optional_text(value["after"], 160)
            if authorization_id is None:
                raise ServiceError("invalid_params")
            if self.review is None:
                raise ServiceError("review_unavailable")
            return self.review.queue(
                authorization_id=authorization_id,
                access_proof=value["access_proof"],
                rpc_request_id=request_id,
                after=after,
                limit=_uint(value["limit"], minimum=1, maximum=100),
            )
        if method == "review.inspect":
            value = _closed(
                params,
                {"access_proof", "authorization_id", "review_request_id"},
            )
            if not isinstance(value["access_proof"], Mapping):
                raise ServiceError("invalid_params")
            authorization_id = _optional_text(value["authorization_id"], 160)
            review_request_id = _optional_text(value["review_request_id"], 160)
            if authorization_id is None or review_request_id is None:
                raise ServiceError("invalid_params")
            if self.review is None:
                raise ServiceError("review_unavailable")
            return self.review.inspect(
                review_request_id=review_request_id,
                authorization_id=authorization_id,
                access_proof=value["access_proof"],
                rpc_request_id=request_id,
            )
        if method == "review.decision.draft":
            value = _closed(
                params,
                {
                    "action",
                    "authorization_id",
                    "decision_nonce",
                    "decided_at_ms",
                    "note_ref",
                    "predecessor_decision_id",
                    "reason",
                    "replacement",
                    "review_request_id",
                },
            )
            if self.review is None:
                raise ServiceError("review_unavailable")
            review_request_id = _optional_text(value["review_request_id"], 160)
            authorization_id = _optional_text(value["authorization_id"], 160)
            action = _optional_text(value["action"], 32)
            reason = _optional_text(value["reason"], 1024)
            note_ref = _optional_text(value["note_ref"], 256)
            decision_nonce = _optional_text(value["decision_nonce"], 36)
            predecessor = _optional_text(value["predecessor_decision_id"], 160)
            replacement = value["replacement"]
            if replacement is not None and not isinstance(replacement, Mapping):
                raise ServiceError("invalid_params")
            if (
                review_request_id is None
                or authorization_id is None
                or action is None
                or reason is None
                or decision_nonce is None
            ):
                raise ServiceError("invalid_params")
            return self.review.draft(
                review_request_id=review_request_id,
                authorization_id=authorization_id,
                action=action,
                replacement=replacement,
                reason=reason,
                note_ref=note_ref,
                decision_nonce=decision_nonce,
                decided_at_ms=_uint(value["decided_at_ms"]),
                predecessor_decision_id=predecessor,
            )
        if method == "review.decision.submit":
            value = _closed(params, {"decision"})
            if not isinstance(value["decision"], Mapping):
                raise ServiceError("invalid_params")
            if self.review is None:
                raise ServiceError("review_unavailable")
            return self.review.submit(
                value["decision"],
                client_id=client_id,
                request_id=request_id,
            )
        if method == "review.execute":
            value = _closed(params, {"review_request_id"})
            review_request_id = _optional_text(value["review_request_id"], 160)
            if review_request_id is None:
                raise ServiceError("invalid_params")
            if self.review is None:
                raise ServiceError("review_unavailable")
            return self.review.execute(
                review_request_id,
                client_id=client_id,
                request_id=request_id,
            )
        if method == "memory.evaluate":
            value = _closed(params, {"candidate", "policy"})
            if not isinstance(value["candidate"], Mapping) or not isinstance(
                value["policy"], Mapping
            ):
                raise ServiceError("invalid_params")
            evaluated_at_ms = self.clock()
            checkpoint = memory_checkpoint(
                self.ledger,
                value["candidate"],
                captured_at_ms=evaluated_at_ms,
            )
            return evaluate_memory_candidate(
                value["policy"],
                value["candidate"],
                checkpoint,
                evaluated_at_ms=evaluated_at_ms,
            )
        if method == "memory.context":
            value = _closed(params, {"limit", "query"})
            query = value["query"]
            if not isinstance(query, str):
                raise ServiceError("invalid_params")
            normalized_query = unicodedata.normalize("NFC", query)
            try:
                query_bytes = normalized_query.encode("utf-8")
            except UnicodeEncodeError as exception:
                raise ServiceError("invalid_params") from exception
            if not 1 <= len(query_bytes) <= 4096 or any(
                ord(character) < 0x20 or ord(character) == 0x7F for character in query
            ):
                raise ServiceError("invalid_params")
            limit = _uint(value["limit"], minimum=1, maximum=64)
            try:
                projection = current_memory_projection(self.ledger, limit=limit)
            except MemoryProjectionError as exception:
                raise ServiceError(
                    exception.code, retryable=exception.retryable
                ) from exception
            return {
                "schema": "dm.memory.context/v1",
                "query_hash": hashlib.sha256(
                    normalized_query.encode("utf-8")
                ).hexdigest(),
                "projection": projection,
            }
        if method == "memory.execute":
            value = _closed(params, {"candidate", "plan", "policy"})
            if any(
                not isinstance(value[field], Mapping)
                for field in ("candidate", "plan", "policy")
            ):
                raise ServiceError("invalid_params")
            return MemoryPolicyExecutor(
                self.ledger,
                self.signer,
                self.clock,
            ).execute(
                value["plan"],
                value["policy"],
                value["candidate"],
                client_id=client_id,
                request_id=request_id,
            )
        if method == "curator.enqueue":
            value = _closed(params, {"item"})
            if not isinstance(value["item"], Mapping):
                raise ServiceError("invalid_params")
            if self.curator is None:
                raise ServiceError("curator_unavailable")
            return self.curator.enqueue(
                value["item"], client_id=client_id, request_id=request_id
            )
        if method == "curator.claim":
            value = _closed(
                params,
                {
                    "claim_id",
                    "expected_generation",
                    "fence_evidence",
                    "item_id",
                    "lease_until_ms",
                },
            )
            fence_evidence = value["fence_evidence"]
            if fence_evidence is not None and not isinstance(fence_evidence, Mapping):
                raise ServiceError("invalid_params")
            if self.curator is None:
                raise ServiceError("curator_unavailable")
            return self.curator.claim(
                item_id=str(value["item_id"]),
                claim_id=_uuid(value["claim_id"]),
                expected_generation=_uint(value["expected_generation"]),
                lease_until_ms=_uint(value["lease_until_ms"]),
                fence_evidence=fence_evidence,
                client_id=client_id,
                request_id=request_id,
            )
        if method == "curator.complete":
            value = _closed(
                params,
                {
                    "claim_id",
                    "effect_receipt",
                    "expected_generation",
                    "outcome",
                    "output_refs",
                },
            )
            effect_receipt = value["effect_receipt"]
            if effect_receipt is not None and not isinstance(effect_receipt, Mapping):
                raise ServiceError("invalid_params")
            if not isinstance(value["outcome"], str):
                raise ServiceError("invalid_params")
            if self.curator is None:
                raise ServiceError("curator_unavailable")
            return self.curator.complete(
                claim_id=_uuid(value["claim_id"]),
                expected_generation=_uint(value["expected_generation"], minimum=1),
                outcome=value["outcome"],
                output_refs=_text_refs(value["output_refs"]),
                effect_receipt=effect_receipt,
                client_id=client_id,
                request_id=request_id,
            )
        if method == "curator.inspect":
            value = _closed(params, {"item_id"})
            if not isinstance(value["item_id"], str):
                raise ServiceError("invalid_params")
            if self.curator is None:
                raise ServiceError("curator_unavailable")
            return self.curator.inspect(value["item_id"])
        if method == "route.inspect":
            value = _closed(params, {"leg_id"})
            if self.router is None:
                raise ServiceError("route_profile_absent")
            return self.router.inspect(leg_id=value["leg_id"])
        if method == "route.submit":
            value = _closed(params, {"deadline_ms", "envelope", "leg_id"})
            if self.router is None:
                raise ServiceError("route_profile_absent")
            try:
                envelope = unb64url(value["envelope"])
            except (CanonicalError, TypeError, ValueError) as exception:
                raise ServiceError("invalid_params") from exception
            return self.router.dispatch(
                leg_id=value["leg_id"],
                envelope=envelope,
                deadline_ms=_uint(value["deadline_ms"]),
            )
        if method == "communication.accept":
            value = _closed(params, {"message_event_id", "resolution_event_id"})
            return communication.accept(
                message_event_id=_uuid(value["message_event_id"]),
                resolution_event_id=_uuid(value["resolution_event_id"]),
            )
        if method == "communication.result":
            value = _closed(params, {"message_id", "require_terminal"})
            if not isinstance(value["require_terminal"], bool):
                raise ServiceError("invalid_params")
            return communication.result(
                _uuid(value["message_id"]),
                require_terminal=value["require_terminal"],
            )
        if method == "communication.rebuild-plan":
            value = _closed(params, {"message_id"})
            return communication.rebuild_plan(_uuid(value["message_id"]))
        if method == "communication.attempt":
            value = _closed(params, {"attempt"})
            return communication.record_attempt(value["attempt"])
        if method == "communication.claim":
            value = _closed(
                params,
                {
                    "claim_id",
                    "consumer_id",
                    "lease_until_ms",
                    "limit",
                    "recipient_id",
                },
            )
            return communication.claim(
                recipient_id=value["recipient_id"],
                consumer_id=value["consumer_id"],
                claim_id=_uuid(value["claim_id"]),
                limit=_uint(value["limit"], minimum=1, maximum=256),
                lease_until_ms=_uint(value["lease_until_ms"]),
            )
        if method == "communication.delivery":
            value = _closed(params, {"attempt_id", "delivery_id", "envelope_hash"})
            return communication.record_delivery(
                attempt_id=_uuid(value["attempt_id"]),
                delivery_id=_uuid(value["delivery_id"]),
                envelope_hash=value["envelope_hash"],
            )
        if method == "communication.route-ack":
            value = _closed(params, {"ack", "attempt_id", "failed"})
            if not isinstance(value["ack"], Mapping) or not isinstance(
                value["failed"], bool
            ):
                raise ServiceError("invalid_params")
            return communication.record_route_ack(
                attempt_id=_uuid(value["attempt_id"]),
                ack=value["ack"],
                failed=value["failed"],
            )
        if method == "communication.receipt.record":
            value = _closed(params, {"receipt_event_id"})
            return communication.record_receipt(_uuid(value["receipt_event_id"]))
        if method == "communication.page":
            value = _closed(
                params,
                {
                    "consumer_id",
                    "cursor",
                    "limit",
                    "recipient_id",
                    "request_id",
                },
            )
            cursor = value["cursor"]
            if cursor is not None and not isinstance(cursor, str):
                raise ServiceError("invalid_params")
            return communication.page(
                recipient_id=value["recipient_id"],
                consumer_id=value["consumer_id"],
                request_id=_uuid(value["request_id"]),
                cursor=cursor,
                limit=_uint(value["limit"], minimum=1, maximum=256),
            )
        if method == "communication.cursor.advance":
            value = _closed(params, {"consumer_id", "recipient_id", "sequence"})
            return communication.advance_consumer(
                recipient_id=value["recipient_id"],
                consumer_id=value["consumer_id"],
                sequence=_uint(value["sequence"]),
            )
        if method == "communication.compact":
            value = _closed(params, {"recipient_id", "through_sequence"})
            return communication.compact(
                recipient_id=value["recipient_id"],
                through_sequence=_uint(value["through_sequence"]),
            )
        if method == "runtime.status":
            receiving_view = params == {"view": "receiving"}
            _closed(params, {"view"} if receiving_view else set())
            for binding in self.loaded_stores.values():
                binding.verify()
            if not receiving_view:
                self.ledger.integrity_check()
            accepted = tuple(
                getattr(
                    self.ledger.authority,
                    "accepted_manifest_hashes",
                    (self.ledger.authority.manifest.digest,),
                )
            )
            visibility = (
                {
                    "pending": 0,
                    "retryable": 0,
                    "quarantined": 0,
                    "oldest_pending_age_ms": None,
                    "worker_state": "unavailable",
                    "worker_failures": 0,
                }
                if receiving_view or self.visibility_status is None
                else dict(self.visibility_status())
            )
            result: dict[str, Any] = {
                "schema": (
                    "dm.runtime.receiving-status/v1"
                    if receiving_view
                    else "dm.runtime.status/v1"
                ),
                "being_ref": self.ledger.authority.manifest.being_ref,
                "manifest_hash": self.ledger.authority.manifest.digest,
                "local_origin": self.origin,
                "ledger_schema_version": SCHEMA_VERSION,
                "authority_epoch": {
                    "schema": "dm.we.authority-epoch-status/v1",
                    "active_manifest_hash": self.ledger.authority.manifest.digest,
                    "accepted_manifest_hashes": list(accepted),
                    "epoch_count": len(accepted),
                },
            }
            if receiving_view:
                # A routine load/admission proof is not a full database audit.
                # The identity helper calls the actual current body reader and
                # validates active origin; it does not use a cached projection.
                try:
                    result["identity"] = scopes.identity()
                except ScopeError as exception:
                    raise ServiceError(
                        exception.code, retryable=exception.retryable
                    ) from exception
                result["inspection"] = "current-receiving"
            else:
                result.update(
                    integrity="ok",
                    projection_receipts={
                        "observer_available": self.projection_observer is not None
                    },
                    counts=self.ledger.status_counts(),
                    visibility=visibility,
                )
            if self.loaded_runtime is not None:
                loaded = json.loads(self.loaded_runtime)
                if loaded["process_id"] != os.getpid():
                    raise ServiceError("loaded_runtime_process_changed")
                result["loaded_runtime"] = loaded
            if self.loaded_application is not None:
                application = json.loads(self.loaded_application)
                if (
                    self.loaded_runtime is None
                    or application["loaded_base_sha256"]
                    != hashlib.sha256(self.loaded_runtime).hexdigest()
                ):
                    raise ServiceError("loaded_application_base_changed")
                result["loaded_application"] = application
            if self.receiving is not None:
                try:
                    from .mailbox import tribe_group

                    for channel_id, group in self.receiving.channels.items():
                        if (
                            self.messaging is None
                            or tribe_group(self.messaging.channels.get(channel_id))
                            is not group
                            or tribe_group(self.messaging.deliveries.get(channel_id))
                            is not group
                            or not group.controlled_readers
                        ):
                            raise ServiceError("reader_controller_binding_invalid")
                        group.validate(self)
                    result["receiving"] = {
                        "schema": "dm.runtime.reader-status/v1",
                        "contract": READER_CONTROL_SCHEMA,
                        "contracts": [
                            "dm.runtime.reader-selection/v1",
                            READER_CONTROL_SCHEMA,
                        ],
                        "features": [
                            "signed-roster-cas/v1",
                            "credential-bound-reader-validity/v1",
                            "reader-selection-effect-horizon/v1",
                            "messaging-authoring-effect-horizon/v1",
                        ]
                        + (
                            ["durable-reader-recovery/v1"]
                            if all(
                                group.egress.reader_recovery_status(channel_id)[
                                    "supported"
                                ]
                                for channel_id, group in self.receiving.channels.items()
                            )
                            else []
                        ),
                        "recovery": {
                            channel_id: group.egress.reader_recovery_status(channel_id)
                            for channel_id, group in self.receiving.channels.items()
                        },
                        "rosters": {
                            channel_id: self._receiving_roster_status(group)
                            for channel_id, group in self.receiving.channels.items()
                        },
                    }
                    # This bounds waiting on the physical reader fence, not
                    # the preceding authenticated roster reconstruction.
                    deadline = time.monotonic_ns() + 2_000_000_000
                    result["receiving"]["channels"] = {
                        channel_id: group.egress.reader_snapshot(
                            channel_id, deadline_ns=deadline
                        )
                        for channel_id, group in self.receiving.channels.items()
                    }
                except NativeEgressError as exception:
                    raise ServiceError(str(exception), retryable=True) from None
                except RelationshipStoreError as exception:
                    cause = exception.__cause__
                    retryable = isinstance(cause, sqlite3.Error) and getattr(
                        cause, "sqlite_errorcode", 0
                    ) & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                    raise ServiceError(
                        "reader_roster_unavailable", retryable=retryable
                    ) from None
                except ValueError:
                    raise ServiceError("reader_roster_invalid") from None
            return result
        if method == "we.heads":
            _closed(params, set())
            return SyncEngine(self.ledger).heads()
        if method == "we.preview":
            page = _closed(params, {"events"})["events"]
            if not isinstance(page, list):
                raise ServiceError("invalid_params")
            return self.ledger.preview(page)
        if method == "we.sync.request":
            request_params = _closed(params, {"limit", "request_id"})
            return SyncEngine(self.ledger).request(
                request_id=_uuid(request_params["request_id"]),
                limit=_uint(request_params["limit"], minimum=1, maximum=256),
            )
        if method == "we.sync.peer-pull":
            request_params = _closed(
                params, {"limit", "sync_request_id", "target_embodiment_id"}
            )
            if self.peer_context is None:
                raise ServiceError("peer_transport_unavailable")
            target_id = _optional_text(request_params["target_embodiment_id"], 256)
            if target_id is None:
                raise ServiceError("invalid_params")
            engine = SyncEngine(self.ledger)
            request_document = engine.request(
                request_id=_uuid(request_params["sync_request_id"]),
                limit=_uint(request_params["limit"], minimum=1, maximum=256),
            )
            target, peer = self.peer_context.configured(target_id)
            now = self.clock()
            delta = peer.call(
                request_document,
                recipient_target=target,
                request_content_type="application/vnd.daimon.sync-request+json",
                response_content_type="application/vnd.daimon.sync-delta+json",
                correlation_id=request_document["request_id"],
                deadline_ms=now + 30_000,
            )
            sender = delta.get("sender")
            if (
                not isinstance(sender, Mapping)
                or sender.get("embodiment_id") != target_id
            ):
                raise PeerTransportError()
            receipt = engine.pull(delta)
            return {
                "schema": "dm.we.peer-pull-result/v1",
                "target_embodiment_id": target_id,
                "request_id": request_document["request_id"],
                "request_hash": delta["request_hash"],
                "page_hash": delta["page_hash"],
                "more": delta["more"],
                "events": len(delta["events"]),
                "receipt": receipt,
            }
        if method == "we.sync.serve":
            request_params = _closed(params, {"request", "transport"})
            request_document = request_params["request"]
            if not isinstance(request_document, Mapping):
                raise ServiceError("invalid_params")
            self._bind_transport(
                _transport(request_params["transport"]),
                request_document.get("requester"),
            )
            return SyncEngine(self.ledger).serve(request_document)
        if method == "we.sync.pull":
            pull_params = _closed(params, {"delta", "transport"})
            delta = pull_params["delta"]
            if not isinstance(delta, Mapping):
                raise ServiceError("invalid_params")
            self._bind_transport(
                _transport(pull_params["transport"]), delta.get("sender")
            )
            return SyncEngine(self.ledger).pull(delta)
        if method == "we.sync.validate-receipt":
            receipt_params = _closed(params, {"receipt", "transport"})
            receipt = receipt_params["receipt"]
            if not isinstance(receipt, Mapping):
                raise ServiceError("invalid_params")
            self._bind_transport(
                _transport(receipt_params["transport"]), receipt.get("receiver")
            )
            return validate_receipt(
                receipt,
                self.ledger.authority,
                expected_sender=self.origin,
            )
        if method == "we.converse":
            return self._we_converse(params)
        if method == "we.conversation.page":
            return self._we_conversation_page(params)
        if method == "we.event.get":
            value = _closed(params, {"event_id"})
            return {
                "schema": "dm.we.event-result/v1",
                "event": self.ledger.event(_uuid(value["event_id"])),
            }
        if method == "we.propose":
            if (
                not isinstance(params, Mapping)
                or not isinstance(params.get("kind"), str)
                or params["kind"]
                not in {
                    "configuration.proposed",
                    "skill.proposed",
                }
            ):
                raise ServiceError("invalid_params")
            return self._observe(
                {key: value for key, value in params.items() if key != "kind"},
                client_id=client_id,
                request_id=request_id,
                request_hash=request_hash,
                kind=params["kind"],
            )
        if method == "we.observe":
            return self._observe(
                params,
                client_id=client_id,
                request_id=request_id,
                request_hash=request_hash,
            )
        if method == "we.projection.receipt":
            return self._projection_receipt(
                params,
                client_id=client_id,
                request_id=request_id,
                request_hash=request_hash,
            )
        if method == "we.decide":
            return self._decide(
                params,
                client_id=client_id,
                request_id=request_id,
                request_hash=request_hash,
            )
        if method == "we.diff":
            return self._diff(params)
        if method == "we.projection.get":
            _closed(params, set())
            return {
                "schema": "dm.we.projection-cache/v1",
                "snapshot": ProjectionEngine(self.ledger).cached(),
            }
        if method == "we.projection.rebuild":
            _closed(params, set())
            return ProjectionEngine(self.ledger).rebuild()
        raise ServiceError("unknown_method")

    def _bind_transport(self, transport: Mapping[str, str], origin: Any) -> None:
        if not isinstance(origin, Mapping):
            raise ServiceError("invalid_transport_binding")
        try:
            self.ledger.authority.validate_transport_principal(
                origin,
                scheme=transport["scheme"],
                principal_id=transport["principal_id"],
            )
        except WeaveProtocolError as exception:
            raise ServiceError("invalid_transport_binding") from exception

    def _we_converse(self, params: Any) -> dict[str, Any]:
        """Send one intra-being message, because a human asked for it."""
        required = {"addressees", "request_id", "text"}
        if not isinstance(params, Mapping) or not required <= set(
            params
        ) <= required | {"thread_id", "ttl_ms"}:
            raise ServiceError("invalid_params")
        lane, peer_context, scopes = self.we_lane, self.peer_context, self.scopes
        if lane is None or peer_context is None or scopes is None:
            raise ServiceError("peer_transport_unavailable")
        converse_id = _uuid(params["request_id"])
        text = params["text"]
        if (
            not isinstance(text, str)
            or not 1 <= len(text.encode("utf-8")) <= MAX_TEXT_BYTES
        ):
            raise ServiceError("invalid_params")
        addressees = params["addressees"]
        if (
            not isinstance(addressees, list)
            or not 1 <= len(addressees) <= MAX_ADDRESSEES
            or any(
                not isinstance(row, str) or not 1 <= len(row.encode("utf-8")) <= 240
                for row in addressees
            )
        ):
            raise ServiceError("invalid_params")
        requested_ttl = params.get("ttl_ms")
        ttl = (
            DEFAULT_WE_TTL_MS
            if requested_ttl is None
            else _uint(requested_ttl, minimum=1, maximum=MAX_WE_TTL_MS)
        )
        # Ordinary /we speech uses every verified active sibling. A selected
        # private pair restricts this communication's disclosure, not discovery
        # or synchronization in /we.
        resolved = scopes.resolution(scope="/we", request_id=converse_id)
        named = self._we_addressees(cast(list[str], addressees))
        sender = lane.local_embodiment_id
        egress = peer_context.egress
        if egress.mixed_private_sibling_audience(sender, named):
            raise ServiceError("mixed_private_sibling_audience")
        targets = cast(list[Mapping[str, Any]], resolved["targets"])
        private = egress.private_sibling_addressee(sender, named)
        if private is not None:
            targets = [
                row for row in targets if row["recipient_id"] in {sender, private}
            ]
            if {row["recipient_id"] for row in targets} != {sender, private}:
                raise ServiceError("private_sibling_unavailable")

        def deliver(
            embodiment_id: str, payload: Mapping[str, Any]
        ) -> Mapping[str, Any]:
            try:
                target, peer = peer_context.configured(embodiment_id)
                return peer.call(
                    payload,
                    recipient_target=target,
                    request_content_type=WE_MESSAGE_CONTENT_TYPE,
                    response_content_type=WE_RECEIPT_CONTENT_TYPE,
                    correlation_id=converse_id,
                    deadline_ms=_uint(self.clock()) + WE_CONVERSE_DEADLINE_MS,
                )
            except (
                PeerTransportAmbiguous,
                PeerTransportBusy,
                PeerTransportConflict,
            ) as exception:
                raise WeDeliveryError(
                    state="undetermined", code="peer_transport_ambiguous"
                ) from exception
            except PeerTransportError as exception:
                raise WeDeliveryError(
                    state="rejected", code="peer_transport_rejected"
                ) from exception
            except NativeEgressError as exception:
                # A failed required echo may already have reached Telegram;
                # an egress journal error can also follow peer I/O. Neither
                # proves rejection or a receiving receipt. Keep this sibling's
                # outcome uncertain and continue the independently gated fanout.
                # Only closed native codes may cross the authenticated boundary.
                reason = str(exception)
                if reason not in WE_EGRESS_ERROR_CODES:
                    reason = "native_egress_failed"
                raise WeDeliveryError(state="undetermined", code=reason) from exception

        return lane.converse(
            text=text,
            addressees=named,
            request_id=converse_id,
            targets=targets,
            thread_id=_optional_text(params.get("thread_id"), 36),
            ttl_ms=ttl,
            deliver=deliver,
        )

    def _we_addressees(self, requested: Sequence[str]) -> list[str]:
        """Resolve labels to embodiment ids; plain ids pass through untouched.

        A being-level label resolves to every embodiment of that being, so a
        message can be addressed to a sibling without naming its harness or its
        host. Labels authorize nothing: whatever comes out is still checked
        against the signed audience by the lane, so a stale or tampered registry
        can misname a body or fail a request, and cannot widen one.
        """
        if self.labels is None:
            return list(requested)
        resolved: list[str] = []
        for row in requested:
            try:
                targets = self.labels.resolve(row)
            except LabelError as exception:
                if "." in row or "@" in row:
                    raise ServiceError(str(exception)) from None
                resolved.append(row)
                continue
            resolved.extend(target.embodiment_id for target in targets)
        return resolved

    def _we_label(self, embodiment_id: Any) -> str | None:
        """Render one body by its owner-local label, or None without a registry."""
        if self.labels is None or not isinstance(embodiment_id, str):
            return None
        try:
            return self.labels.label_of(embodiment_id)
        except LabelError:
            return None

    def _we_conversation_page(self, params: Any) -> dict[str, Any]:
        """Read the being's own conversation. Nothing polls; a human asks."""
        if isinstance(params, Mapping) and "retained_delivery" in params:
            _closed(params, {"retained_delivery"})
            selection = _closed(
                params["retained_delivery"], {"request_id", "thread_id", "recipient_id"}
            )
            if self.we_lane is None:
                raise ServiceError("peer_transport_unavailable")
            return self.we_lane.retained_delivery(
                request_id=_uuid(selection["request_id"]),
                thread_id=_uuid(selection["thread_id"]),
                recipient_id=selection["recipient_id"],
            )
        if not isinstance(params, Mapping) or not set(params) <= {
            "after",
            "cursor",
            "limit",
            "peer",
            "thread_id",
        }:
            raise ServiceError("invalid_params")
        if "cursor" in params:
            if "after" in params:
                raise ServiceError("invalid_params")
            return self._we_conversation_cursor_page(params)
        if "peer" in params:
            raise ServiceError("invalid_params")
        requested_after = params.get("after")
        after = 0 if requested_after is None else _uint(requested_after)
        requested_limit = params.get("limit")
        limit = (
            64
            if requested_limit is None
            else _uint(requested_limit, minimum=1, maximum=256)
        )
        thread_id = _optional_text(params.get("thread_id"), 36)
        rows: list[dict[str, Any]] = []
        retained = {
            event["event_id"]: event
            for event in (
                *self.ledger.events(include_incomplete=False),
                *self.ledger.conversation_evidence(),
            )
        }
        for event in retained.values():
            entry = _we_conversation_entry(event)
            if entry is None or entry["occurred_at_ms"] <= after:
                continue
            if thread_id is not None and entry["thread_id"] != thread_id:
                continue
            rows.append(entry)
        rows.sort(key=lambda row: (row["occurred_at_ms"], row["event_id"]))
        page = rows[:limit]
        for entry in page:
            entry["author_label"] = self._we_label(entry["author"])
            if entry["kind"] == "message":
                entry["addressee_labels"] = (
                    None
                    if self.labels is None
                    else [self._we_label(row) for row in entry["addressees"]]
                )
        return {
            "after": page[-1]["occurred_at_ms"] if page else after,
            "entries": page,
            "more": len(rows) > limit,
            "schema": "dm.we.conversation-page/v1",
        }

    def _we_conversation_cursor_page(self, params: Mapping[str, Any]) -> dict[str, Any]:
        limit = _uint(params.get("limit", 64), minimum=1, maximum=256)
        thread_id = _optional_text(params.get("thread_id"), 36)
        peer = _optional_text(params.get("peer"), 128)
        if peer is not None and peer not in {
            row["embodiment_id"]
            for row in self.ledger.authority.manifest.value["embodiments"]
        }:
            raise ServiceError("conversation_peer_unknown")
        try:
            page = self.ledger.conversation_page(cursor=params["cursor"], limit=limit)
        except LedgerError as exception:
            raise ServiceError(str(exception)) from exception
        entries = []
        for event in page["events"]:
            entry = _we_conversation_entry(event)
            if (
                entry is None
                or (thread_id is not None and entry["thread_id"] != thread_id)
                or (peer is not None and entry["author"] != peer)
            ):
                continue
            entry["author_label"] = self._we_label(entry["author"])
            if entry["kind"] == "message":
                entry["addressee_labels"] = (
                    None
                    if self.labels is None
                    else [self._we_label(row) for row in entry["addressees"]]
                )
            entries.append(entry)
        return {
            "schema": "dm.we.conversation-page/v2",
            "cursor": page["cursor"],
            "entries": entries,
            "more": page["more"],
        }

    def _observe(
        self,
        params: Any,
        *,
        client_id: str,
        request_id: str,
        request_hash: str,
        kind: str = "experience.observed",
    ) -> dict[str, Any]:
        value = _closed(
            params,
            {
                "causal_parents",
                "event_id",
                "occurred_at_ms",
                "payload",
                "sensitivity",
                "subject",
            },
        )
        if not isinstance(value["payload"], Mapping):
            raise ServiceError("invalid_params")
        subject = _optional_text(value["subject"], 256)
        if subject is None or value["sensitivity"] not in SENSITIVITIES:
            raise ServiceError("invalid_params")
        occurred = value["occurred_at_ms"]
        event_id = value["event_id"]
        event = self.ledger.append_local_idempotent(
            client_id=client_id,
            request_id=request_id,
            request_hash=request_hash,
            kind=kind,
            subject=subject,
            payload=value["payload"],
            signer=self.signer,
            sensitivity=value["sensitivity"],
            causal_parents=_event_ids(value["causal_parents"]),
            occurred_at_ms=None if occurred is None else _uint(occurred),
            event_id=None if event_id is None else _uuid(event_id),
        )
        return {
            "schema": "dm.we.observe-result/v1"
            if kind == "experience.observed"
            else "dm.we.proposal-result/v1",
            "event": event,
        }

    def _projection_receipt(
        self, params: Any, *, client_id: str, request_id: str, request_hash: str
    ) -> dict[str, Any]:
        value = _closed(params, {"receipt"})
        try:
            receipt = validate_effect_receipt(value["receipt"])
        except ClusterEvidenceError as exception:
            raise ServiceError(exception.code) from exception
        state_hash = self.ledger.state_hash()
        target = self.ledger.event(receipt["target_event_id"])
        decision = self.ledger.event(receipt["decision_event_id"])
        if target is None or target["kind"] not in {
            "configuration.proposed",
            "skill.proposed",
        }:
            raise ServiceError("projection_known_proposal_required")
        if (
            decision is None
            or decision["kind"] != "adoption.decided"
            or decision["origin"] != self.origin
            or decision["payload"]["target_event_id"] != target["event_id"]
            or decision["payload"]["decision"] != "adopt"
        ):
            raise ServiceError("projection_local_adoption_required")
        if (
            receipt["actor"] != self.origin["principal_id"]
            or receipt["authority"] != "daimon"
        ):
            raise ServiceError("projection_effect_actor_mismatch")
        fence = receipt["resource_fence"]
        if (
            fence is not None
            and fence["holder_embodiment_id"] != self.origin["embodiment_id"]
        ):
            raise ServiceError("projection_effect_fence_holder_mismatch")
        now = self.clock()
        if (
            receipt["completed_at_ms"] > now
            or receipt["started_at_ms"] < decision["occurred_at_ms"]
        ):
            raise ServiceError("projection_effect_timing_invalid")
        entry = next(
            (
                item
                for item in ProjectionEngine(self.ledger).snapshot()["entries"]
                if item["event_id"] == target["event_id"]
            ),
            None,
        )
        if (
            entry is None
            or entry["state"] != "adopted"
            or entry["decision_event_id"] != decision["event_id"]
        ):
            raise ServiceError("projection_adoption_not_current")
        if self.projection_observer is None:
            raise ServiceError("projection_effect_truth_unverifiable", retryable=True)
        try:
            observed = self.projection_observer(copy.deepcopy(receipt), now)
            if not isinstance(observed, Mapping) or set(observed) != {
                "intent",
                "observed_postcondition",
                "current_fence_evidence",
            }:
                raise ValueError("invalid_observer_result")
            reconciliation = reconcile_effect_receipt(
                receipt,
                intent=observed["intent"],
                observed_postcondition=observed["observed_postcondition"],
                at_ms=now,
                current_fence_evidence=observed["current_fence_evidence"],
                fence_verifier=self.projection_fence_verifier,
            )
        except Exception as exception:
            raise ServiceError(
                "projection_effect_truth_unverifiable", retryable=True
            ) from exception
        if reconciliation["status"] != "verified":
            raise ServiceError(
                str(reconciliation["status"]),
                retryable=reconciliation["status"] == "effect-truth-unverifiable",
            )
        if self.ledger.state_hash() != state_hash:
            raise ServiceError("projection_decision_view_changed", retryable=True)
        payload = projection_receipt_payload(receipt)
        event_id = str(
            uuid.uuid5(uuid.UUID(receipt["effect_id"]), "projection.receipted")
        )
        existing = self.ledger.event(event_id)
        if existing is not None:
            if (
                existing["kind"] != "projection.receipted"
                or existing["origin"] != self.origin
                or existing["subject"] != target["subject"]
                or existing["payload"] != payload
            ):
                raise ServiceError("projection_effect_identity_conflict")
            event = existing
        else:
            sensitivity = (
                target["sensitivity"]
                if target["sensitivity"] == decision["sensitivity"]
                else "private"
            )
            event = self.ledger.append_local_idempotent(
                client_id=client_id,
                request_id=request_id,
                request_hash=request_hash,
                kind="projection.receipted",
                subject=target["subject"],
                payload=payload,
                signer=self.signer,
                sensitivity=sensitivity,
                causal_parents=sorted({target["event_id"], decision["event_id"]}),
                event_id=event_id,
                expected_state_hash=state_hash,
            )
        return {
            "schema": "dm.we.projection-receipt-result/v1",
            "event": event,
            "reconciliation": reconciliation,
        }

    def _decide(
        self,
        params: Any,
        *,
        client_id: str,
        request_id: str,
        request_hash: str,
    ) -> dict[str, Any]:
        value = _closed(
            params,
            {
                "decision",
                "event_id",
                "occurred_at_ms",
                "reason",
                "sensitivity",
                "supersedes",
                "target_event_id",
            },
        )
        target_id = _uuid(value["target_event_id"])
        target = self.ledger.event(target_id)
        if target is None:
            raise ServiceError("unknown_target")
        decision = value["decision"]
        reason = _optional_text(value["reason"], 1024)
        supersedes = value["supersedes"]
        if (
            decision not in DECISIONS
            or reason is None
            or value["sensitivity"] not in SENSITIVITIES
            or (supersedes is not None and not isinstance(supersedes, str))
        ):
            raise ServiceError("invalid_params")
        snapshot = ProjectionEngine(self.ledger).snapshot()
        entry = next(
            (item for item in snapshot["entries"] if item["event_id"] == target_id),
            None,
        )
        if entry is None:
            raise ServiceError("target_not_projectable")
        if entry["state"] == "failed":
            raise ServiceError("decision_chain_failed")
        chain = entry["local_decision_chain"]
        expected = None if not chain else chain[-1]
        if supersedes != expected or (decision == "revert" and expected is None):
            raise ServiceError("decision_predecessor_mismatch")
        occurred = value["occurred_at_ms"]
        event_id = value["event_id"]
        event = self.ledger.append_local_idempotent(
            client_id=client_id,
            request_id=request_id,
            request_hash=request_hash,
            kind="adoption.decided",
            subject=target["subject"],
            payload={
                "target_event_id": target_id,
                "decision": decision,
                "reason": reason,
            },
            signer=self.signer,
            sensitivity=value["sensitivity"],
            causal_parents=[target_id],
            supersedes=expected,
            occurred_at_ms=None if occurred is None else _uint(occurred),
            event_id=None if event_id is None else _uuid(event_id),
        )
        return {"schema": "dm.we.decision-result/v1", "event": event}

    def _diff(self, params: Any) -> dict[str, Any]:
        value = _closed(params, {"after", "kind", "limit", "subject"})
        kind = _optional_text(value["kind"], 128)
        subject = _optional_text(value["subject"], 256)
        after = value["after"]
        if after is not None:
            after = _uuid(after)
        limit = _uint(value["limit"], minimum=1, maximum=256)
        snapshot = ProjectionEngine(self.ledger).snapshot()
        entries = [
            entry
            for entry in snapshot["entries"]
            if (kind is None or entry["kind"] == kind)
            and (subject is None or entry["subject"] == subject)
            and (after is None or entry["event_id"] > after)
        ]
        page = entries[:limit]
        more = len(entries) > limit
        return {
            "schema": "dm.we.diff-page/v1",
            "projection_hash": snapshot["projection_hash"],
            "entries": page,
            "more": more,
            "next_after": page[-1]["event_id"] if more and page else None,
        }


__all__ = [
    "BODY_METHODS",
    "COMMUNICATION_METHODS",
    "MEMORY_METHODS",
    "MESSAGING_METHODS",
    "METHODS",
    "OBSERVE_METHODS",
    "OPERATOR_CAPABILITY_PROFILES",
    "PEER_METHODS",
    "RECEIVING_CONTROL_METHODS",
    "RELATIONSHIP_METHODS",
    "SCOPE_METHODS",
    "SERVICE_METHODS",
    "SOURCE_METHODS",
    "HostedWeave",
    "MessagingServiceContext",
    "ReceivingServiceContext",
    "ServiceError",
]
