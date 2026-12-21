"""Mandatory, owner-installed release authority for every inter-daimon effect.

The controller is deliberately not a model-facing API.  Native stores borrow their
already-open ``BEGIN IMMEDIATE`` transaction when admitting an obligation.  The
single process fence covers current-authority revalidation, issuance of a typed
one-call permit, and consumption at the external effect boundary.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, ExitStack, contextmanager, suppress
from contextvars import ContextVar
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, Literal, Protocol, TypeVar

from .canonical import canonical_bytes
from .identity import validate_validity, validity_contains
from .mandatory_echo import (
    MAX_RECORDS,
    ConversationJournalTransport,
    EchoError,
    EchoJournal,
    EchoTransport,
    MandatoryEcho,
    RetryDecision,
    _record_part_result,
    validate_policy,
)
from .mandatory_echo import (
    _status as _echo_status,
)
from .telegram_mirror import PlainTelegramTransport


class NativeEgressError(ValueError):
    """Stable, bounded failure without native bytes, projection text, or secrets."""

    recovery_failure: dict[str, str] | None = None


class ReaderSelectionAuthorityExpired(NativeEgressError):
    """Fresh control refused before mutation or after a confirmed rollback."""

    def __init__(self) -> None:
        super().__init__("reader_selection_authority_expired")


READER_VALIDITY_SCHEMA: Final = "dm.receiving.reader/v2"
READER_CONTROL_SCHEMA: Final = "dm.runtime.reader-selection/v2"
READER_STARTUP_TIMEOUT_NS: Final = 60_000_000_000


def _recovery_failure(stage: str, failure: Exception) -> dict[str, str]:
    """Closed diagnostic values; never retain arbitrary exception contents."""
    code = "verification_failed"
    if isinstance(failure, ValueError) and str(failure) in {
        "reader_journal_deadline_expired",
        "reader_journal_record_invalid",
        "reader_journal_chain_invalid",
        "tribe_record_corrupt",
        "messaging_binding_rejected",
    }:
        code = str(failure)
    elif isinstance(failure, sqlite3.Error):
        code = "storage_busy_or_unavailable"
    elif isinstance(failure, OSError):
        code = "storage_unavailable"
    return {"stage": stage, "code": code}


def _reader_validity(row: Mapping[str, Any]) -> dict[str, Any]:
    if row.get("schema") == READER_VALIDITY_SCHEMA:
        return validate_validity(row["validity"])
    return validate_validity(
        {"mode": "finite", "not_before_ms": 0, "not_after_ms": row["expires_at_ms"]}
    )


def _freeze_reader(row: Mapping[str, Any]) -> Mapping[str, Any]:
    return MappingProxyType(
        {
            **row,
            "wire_read": tuple(row["wire_read"]),
            "authority_epochs": tuple(row["authority_epochs"]),
            **(
                {"validity": MappingProxyType(_reader_validity(row))}
                if row.get("schema") == READER_VALIDITY_SCHEMA
                else {}
            ),
        }
    )


class SyntheticEchoTransport:
    """Deterministic external-network double for synthetic drivers and unit tests."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []

    def send(self, request: dict[str, Any]) -> bytes:
        snapshot = json.loads(json.dumps(request))
        self.requests.append(snapshot)
        message = {
            "message_id": len(self.requests),
            "date": 1,
            "chat": {"id": -100137, "type": "supergroup"},
            "from": {"id": 137, "is_bot": True, "first_name": "DM137"},
            "text": snapshot["text"],
        }
        return json.dumps(
            {"ok": True, "result": message}, separators=(",", ":")
        ).encode()


def synthetic_visibility(*, clock: Callable[[], int]) -> MandatoryEgressController:
    """Construct the real controller with a deterministic Telegram network double."""

    return MandatoryEgressController(
        policy={
            "schema": "daimon-visibility-policy/v2",
            "generation": 1,
            "origin": "synthetic-driver",
            "bot_id": 137,
            "chat_id": -100137,
            "topic_id": None,
            "representation": "plain-json/v2",
            "acceptance_digest": "d" * 64,
            "proof_key_id": "synthetic-only",
        },
        proof_key=b"\x89" * 32,
        transport=SyntheticEchoTransport(),
        clock=clock,
        catalog_mode="synthetic",
    )


def closed_visibility(
    *,
    clock: Callable[[], int],
    catalog_mode: Literal["validate", "migrate"] = "validate",
) -> MandatoryEgressController:
    """Fail-closed composition; migration mode may install schema but never release."""

    return MandatoryEgressController(
        policy={
            "schema": "daimon-visibility-policy/v2",
            "generation": 1,
            "origin": "receive-only",
            "bot_id": 1,
            "chat_id": -1,
            "topic_id": None,
            "representation": "plain-json/v2",
            "acceptance_digest": "0" * 64,
            "proof_key_id": "unavailable",
        },
        proof_key=b"\0" * 32,
        transport=None,
        clock=clock,
        catalog_mode=catalog_mode,
    )


def _owner_file(path: Path, *, maximum: int) -> bytes:
    try:
        before = path.lstat()
        if (
            stat.S_ISLNK(before.st_mode)
            or not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.geteuid()
            or stat.S_IMODE(before.st_mode) & 0o077
            or before.st_nlink != 1
            or not 0 < before.st_size <= maximum
        ):
            raise ValueError
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
        try:
            opened = os.fstat(descriptor)
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_uid != os.geteuid()
                or stat.S_IMODE(opened.st_mode) & 0o077
                or opened.st_nlink != 1
                or not 0 < opened.st_size <= maximum
                or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
            ):
                raise ValueError
            chunks: list[bytes] = []
            remaining = maximum + 1
            while remaining:
                chunk = os.read(descriptor, remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            after = os.fstat(descriptor)
            if (after.st_dev, after.st_ino, after.st_size) != (
                opened.st_dev,
                opened.st_ino,
                opened.st_size,
            ) or after.st_nlink != 1:
                raise ValueError
        finally:
            os.close(descriptor)
        if not 0 < len(raw) <= maximum or len(raw) != opened.st_size:
            raise ValueError
        return raw
    except (OSError, ValueError):
        raise NativeEgressError("egress_installation_invalid") from None


OwnerBindingVerifier = Callable[[object, object], None]
ParticipantBindingVerifier = Callable[[str, object, object], None]

_SAFE_LEAF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _closed(value: object, fields: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError
    return value


def _sha256(value: object) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ValueError
    return value


def _strict_document(raw: bytes) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError
            value[key] = item
        return value

    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict) or canonical_bytes(value) != raw:
        raise ValueError
    return value


def _binding_actor(binding: object, document_sha256: str) -> tuple[str, str]:
    row = _closed(binding, {"schema", "body", "signature"})
    if row["schema"] != "dm.messaging.operator-binding/v1":
        raise ValueError
    body = row["body"]
    if (
        not isinstance(body, dict)
        or body.get("application_sha256") != document_sha256
        or not isinstance(body.get("being_ref"), str)
        or not isinstance(body.get("runtime_id"), str)
    ):
        raise ValueError
    return body["being_ref"], body["runtime_id"]


def load_owner_visibility(
    installation: Mapping[str, Any],
    *,
    directory: Path,
    expected_application_sha256: str,
    verify_owner_binding: OwnerBindingVerifier,
    verify_participant_binding: ParticipantBindingVerifier,
    clock: Callable[[], int] = lambda: time.time_ns() // 1_000_000,
    catalog_mode: Literal["validate", "migrate"] = "validate",
    presentation_resolver: Callable[[str], str] | None = None,
) -> MandatoryEgressController:
    """Verify one closed signed installation and construct an offline controller."""

    try:
        envelope = _closed(dict(installation), {"document", "binding"})
        portable = (
            isinstance(envelope["document"], dict)
            and envelope["document"].get("schema")
            == "dm.messaging.visibility-installation/v2"
        )
        document = _closed(
            envelope["document"],
            {
                "schema",
                "generation",
                "runtime_id",
                "application_sha256",
                "disclosure",
                "acceptance_set",
                "policy",
                "secrets",
                "publication_backend" if portable else "telegram_qualification",
            }
            | (
                {"private_sibling_visibility", "additional_private_sibling_visibility"}
                & envelope["document"].keys()
                if isinstance(envelope["document"], dict)
                else set()
            ),
        )
        if (
            document["schema"]
            != (
                "dm.messaging.visibility-installation/v2"
                if portable
                else "dm.messaging.visibility-installation/v1"
            )
            or type(document["generation"]) is not int
            or not 0 < document["generation"] < 2**52
            or not isinstance(document["runtime_id"], str)
            or not document["runtime_id"]
            or _sha256(document["application_sha256"])
            != _sha256(expected_application_sha256)
        ):
            raise ValueError
        installation_sha256 = _digest(canonical_bytes(document))
        verify_owner_binding(document, envelope["binding"])
        owner_actor, owner_runtime_id = _binding_actor(
            envelope["binding"], installation_sha256
        )
        if owner_runtime_id != document["runtime_id"]:
            raise ValueError

        disclosure = _closed(
            document["disclosure"],
            {
                "schema",
                "issued_at_ms",
                "destination",
                "scope",
                "scope_sha256",
                "participants",
                "risk",
            },
        )
        destination = _closed(
            disclosure["destination"],
            (
                {"publication", "representation"}
                if portable
                else {"bot_id", "chat_id", "topic_id", "representation"}
            ),
        )
        scope = _closed(disclosure["scope"], {"mode", "channels", "projected_content"})
        channels = scope["channels"]
        participants = disclosure["participants"]
        pair_only = portable and scope["mode"] == PRIVATE_SIBLING_SCOPE
        risks = PORTABLE_VISIBILITY_SCOPE_RISKS if portable else VISIBILITY_SCOPE_RISKS
        if (
            disclosure["schema"]
            != (
                "dm.messaging.visibility-disclosure/v2"
                if portable
                else "dm.messaging.visibility-disclosure/v1"
            )
            or type(disclosure["issued_at_ms"]) is not int
            or not 0 <= disclosure["issued_at_ms"] < 2**52
            or disclosure["scope_sha256"] != _digest(canonical_bytes(scope))
            or scope["mode"] not in risks
            or scope["projected_content"] != "complete-plaintext-content-and-metadata"
            or not isinstance(channels, list)
            or (bool(channels) == pair_only)
            or not isinstance(participants, list)
            or participants != sorted(set(participants))
            or owner_actor not in participants
            or disclosure["risk"] != risks[scope["mode"]]
        ):
            raise ValueError
        disclosed_participants: set[str] = set()
        for channel in channels:
            if isinstance(channel, dict) and channel.get("direction") == "group":
                group = _closed(
                    channel,
                    {
                        "channel_id",
                        "direction",
                        "local_being_ref",
                        "tribe_ref",
                        "membership_ref",
                        "participants",
                    },
                )
                if (
                    not isinstance(group["channel_id"], str)
                    or not group["channel_id"]
                    or group["local_being_ref"] != owner_actor
                    or not isinstance(group["tribe_ref"], str)
                    or not group["tribe_ref"]
                    or not isinstance(group["membership_ref"], str)
                    or not group["membership_ref"]
                    or group["participants"] != participants
                ):
                    raise ValueError
                disclosed_participants.update(participants)
                continue
            channel = _closed(
                channel,
                {
                    "channel_id",
                    "direction",
                    "local_being_ref",
                    "peer_being_ref",
                    "bootstrap_policy",
                    "relationship_disclosure",
                },
            )
            if (
                not isinstance(channel["channel_id"], str)
                or not channel["channel_id"]
                or channel["direction"] not in {"incoming", "outgoing"}
                or not isinstance(channel["bootstrap_policy"], dict)
                or not isinstance(channel["relationship_disclosure"], dict)
            ):
                raise ValueError
            for name in ("local_being_ref", "peer_being_ref"):
                if not isinstance(channel[name], str) or not channel[name]:
                    raise ValueError
                disclosed_participants.add(channel[name])
        if pair_only:
            if (
                participants != [owner_actor]
                or "private_sibling_visibility" not in document
            ):
                raise ValueError
        elif disclosed_participants != set(participants):
            raise ValueError

        acceptance_set = _closed(
            document["acceptance_set"],
            {"schema", "disclosure_sha256", "bindings"},
        )
        disclosure_sha256 = _digest(canonical_bytes(disclosure))
        bindings = acceptance_set["bindings"]
        if (
            acceptance_set["schema"] != "dm.messaging.visibility-acceptance-set/v1"
            or acceptance_set["disclosure_sha256"] != disclosure_sha256
            or not isinstance(bindings, list)
            or len(bindings) != len(participants)
        ):
            raise ValueError
        binding_actors = []
        for participant, binding in zip(participants, bindings, strict=True):
            actor, _runtime_id = _binding_actor(binding, disclosure_sha256)
            if actor != participant:
                raise ValueError
            verify_participant_binding(participant, disclosure, binding)
            binding_actors.append(actor)
        if binding_actors != participants:
            raise ValueError

        policy = _closed(
            document["policy"],
            {
                "schema",
                "generation",
                "origin",
                "representation",
                "acceptance_digest",
                "proof_key_id",
            }
            | ({"publication"} if portable else {"bot_id", "chat_id", "topic_id"}),
        )
        validate_policy(policy)
        if (
            policy["generation"] != document["generation"]
            or policy["acceptance_digest"] != _digest(canonical_bytes(acceptance_set))
            or any(
                destination[name] != policy[name]
                for name in (
                    ("publication", "representation")
                    if portable
                    else ("bot_id", "chat_id", "topic_id", "representation")
                )
            )
        ):
            raise ValueError

        transport: EchoTransport | None
        if portable:
            if policy["schema"] != "daimon-visibility-policy/v3":
                raise ValueError
            secrets = _closed(document["secrets"], {"proof_key_file"})
            if (
                not isinstance(secrets["proof_key_file"], str)
                or _SAFE_LEAF.fullmatch(secrets["proof_key_file"]) is None
            ):
                raise ValueError
            proof_key = _owner_file(directory / secrets["proof_key_file"], maximum=32)
            if len(proof_key) != 32 or policy["proof_key_id"] != "sha256:" + _digest(
                proof_key
            ):
                raise ValueError
            backend = _closed(document["publication_backend"], {"kind", "socket_path"})
            if backend["kind"] != "owner-unix/v1" or not isinstance(
                backend["socket_path"], str
            ):
                raise ValueError
            transport = (
                None
                if pair_only
                else ConversationJournalTransport(Path(backend["socket_path"]))
            )
        else:
            secrets = _closed(
                document["secrets"],
                {"telegram_token_file", "telegram_token_sha256", "proof_key_file"},
            )
            for name in ("telegram_token_file", "proof_key_file"):
                if (
                    not isinstance(secrets[name], str)
                    or _SAFE_LEAF.fullmatch(secrets[name]) is None
                ):
                    raise ValueError
            token_raw = _owner_file(
                directory / secrets["telegram_token_file"], maximum=160
            )
            proof_key = _owner_file(directory / secrets["proof_key_file"], maximum=32)
            token_sha256 = _digest(token_raw)
            if (
                secrets["telegram_token_sha256"] != token_sha256
                or len(proof_key) != 32
                or policy["proof_key_id"] != "sha256:" + _digest(proof_key)
            ):
                raise ValueError
            token = token_raw.decode("ascii")
            if token.split(":", 1)[0] != str(policy["bot_id"]):
                raise ValueError

            qualification = _closed(
                document["telegram_qualification"],
                {
                    "schema",
                    "qualified_at_ms",
                    "token_sha256",
                    "get_me_bot_id",
                    "probe_chat_id",
                    "probe_topic_id",
                    "probe_message_id",
                    "probe_text_sha256",
                },
            )
            if (
                qualification["schema"] != "dm.messaging.telegram-qualification/v1"
                or type(qualification["qualified_at_ms"]) is not int
                or not 0 <= qualification["qualified_at_ms"] < 2**52
                or qualification["token_sha256"] != token_sha256
                or qualification["get_me_bot_id"] != policy["bot_id"]
                or qualification["probe_chat_id"] != policy["chat_id"]
                or qualification["probe_topic_id"] != policy["topic_id"]
                or type(qualification["probe_message_id"]) is not int
                or qualification["probe_message_id"] <= 0
            ):
                raise ValueError
            _sha256(qualification["probe_text_sha256"])
            transport = PlainTelegramTransport(
                token=token,
                bot_id=policy["bot_id"],
                chat_id=policy["chat_id"],
                topic_id=policy["topic_id"],
                reference_directory=(
                    Path(os.environ["DM_TRIBU_REFERENCE_DIRECTORY"])
                    if os.environ.get("DM_TRIBU_REFERENCE_DIRECTORY")
                    else None
                ),
            )
        mirror_siblings = (
            pair_only or scope["mode"] == "all-inter-daimon-and-sibling-conversations"
        )
        private_sibling = None
        additional_siblings: tuple[_PrivateSiblingVisibility, ...] = ()
        if "additional_private_sibling_visibility" in document and (
            pair_only
            or "private_sibling_visibility" not in document
            or not isinstance(document["additional_private_sibling_visibility"], list)
            or not document["additional_private_sibling_visibility"]
        ):
            raise ValueError
        if "private_sibling_visibility" in document:
            if not mirror_siblings or participants != [owner_actor]:
                raise ValueError
            selection = document["private_sibling_visibility"]
            if pair_only and (
                selection.get("destination") != disclosure["destination"]
                or selection.get("publication_backend")
                != document["publication_backend"]
            ):
                raise ValueError
            owner_embodiment = envelope["binding"]["body"]["origin"]["embodiment_id"]
            private_sibling = _private_sibling_visibility(
                selection,
                owner_embodiment=owner_embodiment,
                base_policy=policy,
            )
            additional_siblings = tuple(
                _private_sibling_visibility(
                    entry, owner_embodiment=owner_embodiment, base_policy=policy
                )
                for entry in document.get("additional_private_sibling_visibility", [])
            )
        return MandatoryEgressController(
            policy=policy,
            proof_key=proof_key,
            transport=transport,
            clock=clock,
            catalog_mode=catalog_mode,
            installation_digest=installation_sha256,
            owner_actor=owner_actor,
            verify_owner_binding=verify_owner_binding,
            presentation_resolver=presentation_resolver,
            mirror_sibling_conversations=mirror_siblings,
            private_sibling_visibility=private_sibling,
            additional_private_sibling_visibility=additional_siblings,
            application_reference=expected_application_sha256,
        )
    except NativeEgressError:
        raise
    except Exception:
        raise NativeEgressError("egress_installation_invalid") from None


def load_owner_visibility_file(
    path: Path,
    *,
    expected_application_sha256: str | None = None,
    verify_owner_binding: OwnerBindingVerifier | None = None,
    verify_participant_binding: ParticipantBindingVerifier | None = None,
    clock: Callable[[], int] = lambda: time.time_ns() // 1_000_000,
    catalog_mode: Literal["validate", "migrate"] = "validate",
    presentation_resolver: Callable[[str], str] | None = None,
) -> MandatoryEgressController:
    """Load a canonical owner-signed installation; missing verifiers fail closed."""

    try:
        if (
            expected_application_sha256 is None
            or verify_owner_binding is None
            or verify_participant_binding is None
        ):
            raise ValueError
        installation = _strict_document(_owner_file(path, maximum=64 * 1024))
    except Exception:
        raise NativeEgressError("egress_installation_invalid") from None
    return load_owner_visibility(
        installation,
        directory=path.parent,
        expected_application_sha256=expected_application_sha256,
        verify_owner_binding=verify_owner_binding,
        verify_participant_binding=verify_participant_binding,
        clock=clock,
        catalog_mode=catalog_mode,
        presentation_resolver=presentation_resolver,
    )


# One being's own `/we` lane: scope resolution, state convergence and sibling
# conversation between its embodiments. These paths never carry an inter-daimon
# logical message. Scope/sync stay private; conversation may be explicitly
# selected by a verified signed owner disclosure for a confirmed mirror.
# The lane is not a bypass flag: it is derived from the catalog's own
# authoritative store tables, it stays authorized and digest-bound, every
# operation is still journaled with a release count, and every event remains in
# the being's ledger where an operator can read it on request. Inter-daimon
# message and evidence egress keeps its confirmed echo.
VISIBILITY_SCOPE_RISKS: Final[dict[str, str]] = {
    "all-inter-daimon-communications": (
        "all-inter-daimon-communication-will-be-posted-as-plaintext-"
        "to-the-fixed-telegram-destination"
    ),
    "all-inter-daimon-and-sibling-conversations": (
        "all-inter-daimon-communication-and-sibling-conversations-will-be-posted-"
        "as-plaintext-to-the-fixed-telegram-destination"
    ),
}
PRIVATE_SIBLING_SCOPE: Final[str] = "private-sibling-pair"
PORTABLE_VISIBILITY_SCOPE_RISKS: Final[dict[str, str]] = {
    PRIVATE_SIBLING_SCOPE: (
        "only-the-selected-sibling-pair-will-be-published-as-plaintext-"
        "to-the-fixed-conversation-audience"
    ),
    "all-inter-daimon-communications": (
        "all-inter-daimon-communication-will-be-published-as-plaintext-"
        "to-the-fixed-conversation-audience"
    ),
    "all-inter-daimon-and-sibling-conversations": (
        "all-inter-daimon-communication-and-sibling-conversations-will-be-"
        "published-as-plaintext-to-the-fixed-conversation-audience"
    ),
}
SIBLING_CONVERSATION_PATHS: Final[frozenset[str]] = frozenset(
    {"peer-converse-request", "peer-converse-response"}
)

INTRA_BEING_LANE_PATHS: Final[frozenset[str]] = frozenset(
    {
        "peer-scope-request",
        "peer-sync-request",
        "peer-scope-response",
        "peer-sync-response",
        "peer-converse-request",
        "peer-converse-response",
    }
)

PEER_EGRESS_PATHS: Final[frozenset[str]] = frozenset(
    {
        "route-provider-request",
        "messaging-evidence-request",
        "messaging-message-request",
        "messaging-evidence-result",
        "messaging-message-result",
        "tribe-message-request",
        "tribe-receipt-request",
        "peer-scope-request",
        "peer-sync-request",
        "peer-scope-response",
        "peer-sync-response",
        "peer-converse-request",
        "peer-converse-response",
    }
)

LEGACY_OPERATION_TABLE_SQL: Final = (
    "CREATE TABLE mandatory_egress_operations ("
    "operation_id TEXT PRIMARY KEY, path_id TEXT NOT NULL, locator TEXT NOT NULL, "
    "native_sha256 TEXT NOT NULL, projection_json BLOB NOT NULL, "
    "projection_sha256 TEXT NOT NULL, echo_operation_id TEXT NOT NULL UNIQUE, "
    "echo_binding_digest TEXT NOT NULL, deadline_ms INTEGER NOT NULL, "
    "authority_head TEXT NOT NULL, created_at_ms INTEGER NOT NULL, "
    "release_count INTEGER NOT NULL DEFAULT 0)"
)
OPERATION_TABLE_SQL: Final = LEGACY_OPERATION_TABLE_SQL[:-1] + ", retirement_json TEXT)"
OPERATION_INDEX_SQL: Final = (
    "CREATE INDEX mandatory_egress_pending ON mandatory_egress_operations "
    "(deadline_ms,operation_id) WHERE retirement_json IS NULL"
)
VISIBILITY_SCHEMA_VERSION: Final = 2
PUBLICATION_RETENTION_MS: Final = 24 * 60 * 60 * 1000
PUBLICATION_RETIREMENT_BATCH: Final = 64


@dataclass(frozen=True)
class OperationBinding:
    """Durable exact-operation reference returned by an authoritative store."""

    catalog_id: str
    path_id: str
    operation_id: str
    locator: str
    native_sha256: str
    projection_sha256: str
    echo_operation_id: str
    echo_binding_digest: str
    deadline_ms: int
    authority_head: str


def verify_echo_retry_command(
    raw: bytes,
    *,
    installation_sha256: str,
    policy_sha256: str,
    operation: OperationBinding,
    latest_attempt_id: str,
    owner_actor: str,
    at_ms: int,
    verify_owner_binding: OwnerBindingVerifier,
) -> RetryDecision:
    """Verify one current owner command over the exact ambiguous native effect."""

    try:
        if type(raw) is not bytes or not 0 < len(raw) <= 8192:
            raise ValueError
        envelope = _closed(_strict_document(raw), {"command", "binding"})
        command = _closed(
            envelope["command"],
            {
                "schema",
                "resolution",
                "visibility_installation_sha256",
                "policy_sha256",
                "catalog_id",
                "path_id",
                "native_operation_id",
                "decision",
            },
        )
        decision = _closed(
            command["decision"],
            {
                "authorization_id",
                "actor",
                "operation_id",
                "binding_digest",
                "attempt_id",
                "approved_at_ms",
                "expires_at_ms",
                "risk",
            },
        )
        verify_owner_binding(command, envelope["binding"])
        actor, _runtime_id = _binding_actor(
            envelope["binding"], _digest(canonical_bytes(command))
        )
        authorization_id = uuid.UUID(decision["authorization_id"])
        if (
            command["schema"] != "dm.messaging.echo-retry-command/v1"
            or command["resolution"] != "retry-ambiguous"
            or command["visibility_installation_sha256"] != installation_sha256
            or command["policy_sha256"] != policy_sha256
            or command["catalog_id"] != operation.catalog_id
            or command["path_id"] != operation.path_id
            or command["native_operation_id"] != operation.operation_id
            or actor != owner_actor
            or decision["actor"] != owner_actor
            or decision["operation_id"] != operation.echo_operation_id
            or decision["binding_digest"] != operation.echo_binding_digest
            or decision["attempt_id"] != latest_attempt_id
            or str(authorization_id) != decision["authorization_id"]
            or authorization_id.version != 4
            or type(decision["approved_at_ms"]) is not int
            or type(decision["expires_at_ms"]) is not int
            or not 0 <= decision["approved_at_ms"] < 2**52
            or not 0 <= decision["expires_at_ms"] < 2**52
            or not decision["approved_at_ms"] <= at_ms < decision["expires_at_ms"]
            or decision["expires_at_ms"] - decision["approved_at_ms"] > 60_000
            or decision["risk"] != "duplicate-platform-post-accepted"
        ):
            raise ValueError
        return RetryDecision(**decision)
    except Exception:
        raise NativeEgressError("egress_retry_unauthorized") from None


class _PermitMarker:
    pass


@dataclass(frozen=True)
class ReleasePermit:
    """Process-local one-call authority; only the controller can create/consume it."""

    binding: OperationBinding
    nonce: str
    _marker: _PermitMarker


class NativeResolver(Protocol):
    def __call__(self, locator: str) -> bytes: ...


class CurrentAuthority(Protocol):
    def __call__(self, binding: OperationBinding) -> bool: ...


@dataclass(frozen=True)
class _Catalog:
    catalog_id: str
    path: Path
    identity: tuple[int, int]
    resolve: NativeResolver
    authorize: CurrentAuthority


@dataclass(frozen=True)
class _NativeHistory:
    operation_id: str
    locator: str
    native_sha256: str
    path_id: str | None = None


_Result = TypeVar("_Result")


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _projection_bytes(projection: Mapping[str, Any]) -> bytes:
    return canonical_bytes(dict(projection))


def native_projection(
    *,
    operation_id: str,
    native: bytes,
    sender: str,
    recipient: str,
    thread_id: str,
    kind: str,
    stage: str,
) -> dict[str, Any]:
    """Build the closed projection used for non-message native effects."""

    return {
        "event_id": operation_id,
        "event_digest": _digest(native),
        "sender": sender,
        "recipients": [recipient],
        "thread_id": thread_id,
        "reply_to": None,
        "kind": kind,
        "content": {"stage": stage},
    }


def _valid_text(value: str, *, maximum: int = 256) -> bool:
    return isinstance(value, str) and 0 < len(value.encode("utf-8")) <= maximum


@dataclass(frozen=True)
class _PrivateSiblingVisibility:
    embodiments: frozenset[str]
    policy: dict[str, Any]
    transport: EchoTransport


PRIVATE_SIBLING_POLICY_ORIGIN: Final = "owner-signed-private-sibling"


def _private_sibling_visibility(
    value: object, *, owner_embodiment: str, base_policy: Mapping[str, Any]
) -> _PrivateSiblingVisibility:
    """Accept one pair and destination covered by the installation signature."""
    row = _closed(
        value,
        {"schema", "embodiments", "destination", "publication_backend"},
    )
    pair = row["embodiments"]
    if (
        row["schema"] != "dm.messaging.private-sibling-visibility/v1"
        or not isinstance(pair, list)
        or len(pair) != 2
        or any(
            not _valid_text(body, maximum=240) or not body.startswith("embodiment:")
            for body in pair
        )
        or sorted(set(pair)) != pair
        or owner_embodiment not in pair
    ):
        raise ValueError
    destination = _closed(row["destination"], {"publication", "representation"})
    if destination["representation"] != "compact-text/v1":
        raise ValueError
    policy = {
        **destination,
        "schema": "daimon-visibility-policy/v3",
        "generation": 1,
        "origin": PRIVATE_SIBLING_POLICY_ORIGIN,
        "proof_key_id": base_policy["proof_key_id"],
        "acceptance_digest": _digest(canonical_bytes(row)),
    }
    validate_policy(policy)
    backend = _closed(row["publication_backend"], {"kind", "socket_path"})
    if backend["kind"] != "owner-unix/v1" or not isinstance(
        backend["socket_path"], str
    ):
        raise ValueError
    return _PrivateSiblingVisibility(
        frozenset(pair),
        policy,
        ConversationJournalTransport(Path(backend["socket_path"])),
    )


@dataclass(frozen=True)
class _ReaderSelection:
    context_sha256: str
    head: str
    controlled: bool = False
    phase: str = "unselected"
    operation_id: str | None = None
    release_digest: str | None = None
    request_sha256: str | None = None
    control_sha256: str | None = None
    readers: tuple[Mapping[str, Any], ...] = ()
    version: int = 1


class MandatoryEgressController:
    """One shared mandatory-visibility controller and one process-wide fence."""

    @property
    def representation(self) -> str:
        """Configured presentation; retained operations keep their own binding."""
        return str(self._policy["representation"])

    def __init__(
        self,
        *,
        policy: Mapping[str, Any],
        proof_key: bytes,
        transport: EchoTransport | None,
        clock: Callable[[], int] = lambda: time.time_ns() // 1_000_000,
        catalog_mode: Literal["validate", "migrate", "synthetic"] = "validate",
        installation_digest: str | None = None,
        owner_actor: str | None = None,
        verify_owner_binding: OwnerBindingVerifier | None = None,
        mirror_sibling_conversations: bool = False,
        presentation_resolver: Callable[[str], str] | None = None,
        private_sibling_visibility: _PrivateSiblingVisibility | None = None,
        additional_private_sibling_visibility: tuple[
            _PrivateSiblingVisibility, ...
        ] = (),
        application_reference: str | None = None,
    ) -> None:
        if not isinstance(proof_key, bytes) or len(proof_key) != 32:
            raise NativeEgressError("egress_proof_key_invalid")
        if application_reference is not None and (
            not isinstance(application_reference, str)
            or _SHA256.fullmatch(application_reference) is None
        ):
            raise NativeEgressError("egress_installation_invalid")
        # The installation's application (or runtime bundle) reference, as
        # verified at load; reported by the publication status (#629 C).
        self._application_reference = application_reference
        # Bound by the composing host: a held pause of a resource stops every
        # fresh publication of it, on every route (#629 A).
        self._publication_control: Any = None
        self._presentation_resolver = presentation_resolver
        self._policy = json.loads(json.dumps(dict(policy)))
        self._proof_key = bytes(proof_key)
        self._transport = transport
        self._clock = clock
        if any(
            value is not None
            for value in (installation_digest, owner_actor, verify_owner_binding)
        ) and (
            not isinstance(installation_digest, str)
            or _SHA256.fullmatch(installation_digest) is None
            or not isinstance(owner_actor, str)
            or not owner_actor
            or verify_owner_binding is None
        ):
            raise NativeEgressError("egress_installation_invalid")
        selections = additional_private_sibling_visibility
        if private_sibling_visibility is not None:
            selections = (private_sibling_visibility, *selections)
        self._private_siblings = {
            selection.embodiments: selection for selection in selections
        }
        if len(self._private_siblings) != len(selections):
            raise NativeEgressError("egress_installation_invalid")
        if type(mirror_sibling_conversations) is not bool or (
            mirror_sibling_conversations
            and (
                (transport is None and not self._private_siblings)
                or installation_digest is None
            )
        ):
            raise NativeEgressError("egress_installation_invalid")
        if self._private_siblings and not mirror_sibling_conversations:
            raise NativeEgressError("egress_installation_invalid")
        self._mirror_sibling_conversations = mirror_sibling_conversations
        self._installation_digest = installation_digest
        self._owner_actor = owner_actor
        self._verify_owner_binding = verify_owner_binding
        if catalog_mode not in {"validate", "migrate", "synthetic"}:
            raise NativeEgressError("egress_catalog_mode_invalid")
        self._catalog_mode: Literal["validate", "migrate", "synthetic"] = catalog_mode
        self._fence = threading.RLock()
        # Publication owns an execution slot, not the native writer fence.
        self._echo_execution = threading.RLock()
        # Owner control and physical writes share this exact fence. A restarted
        # compositor never inherits a positive selection from retained evidence.
        self._reader_instance_id = str(uuid.uuid4())
        self._reader_instance_pid = os.getpid()
        self._reader_selections: dict[str, _ReaderSelection] = {}
        self._reader_recovery: dict[str, dict[str, Any]] = {}
        # Runtime-global group transport capacity, shared even if owner-local
        # composition reconstructs an application object over the same catalog.
        # These are admission bounds, never publication/authority permissions.
        self._group_speech_slots = threading.BoundedSemaphore(4)
        self._group_control_slots = threading.BoundedSemaphore(2)
        self._group_send_slots = threading.BoundedSemaphore(2)
        self._group_transport_lock = threading.Lock()
        self._group_transport_inflight: set[tuple[str, str, str]] = set()
        self._attempt_deadline: ContextVar[int | None] = ContextVar(
            "native_egress_attempt_deadline", default=None
        )
        self._catalogs: dict[str, _Catalog] = {}
        self._paths: dict[str, set[str]] = {}
        self._registry_closed = False
        self._validated_paths: frozenset[str] | None = None
        self._permit_marker = _PermitMarker()
        self._live_permits: set[str] = set()
        self._worker_lock = threading.Lock()
        self._worker_state = "stopped"
        self._worker_failures = 0

    @property
    def policy_digest(self) -> str:
        return _digest(canonical_bytes(self._policy))

    def register_reader_channel(
        self, channel_id: str, context_sha256: str, *, controlled: bool = False
    ) -> None:
        """Bind a loaded group once; reconstruction cannot replace its context."""
        if (
            not _valid_text(channel_id, maximum=128)
            or not isinstance(context_sha256, str)
            or _SHA256.fullmatch(context_sha256) is None
            or type(controlled) is not bool
        ):
            raise NativeEgressError("reader_context_invalid")
        with self._fence:
            previous = self._reader_selections.get(channel_id)
            if previous is not None:
                if (
                    previous.context_sha256 != context_sha256
                    or previous.controlled != controlled
                ):
                    raise NativeEgressError("reader_context_conflict")
                return
            self._reader_selections[channel_id] = _ReaderSelection(
                context_sha256,
                _digest(
                    canonical_bytes(
                        [
                            self._reader_instance_id,
                            channel_id,
                            context_sha256,
                            controlled,
                        ]
                    )
                ),
                controlled=controlled,
            )

    def _reader_snapshot(self, channel_id: str) -> dict[str, Any]:
        selected = self._reader_selections.get(channel_id)
        if selected is None or self._reader_instance_pid != os.getpid():
            raise NativeEgressError("reader_context_unavailable")
        return {
            "schema": (
                "dm.receiving.reader-selection/v2"
                if selected.version == 2
                else "dm.receiving.reader-selection/v1"
            ),
            "process_instance_id": self._reader_instance_id,
            "process_id": self._reader_instance_pid,
            "channel_id": channel_id,
            "context_sha256": selected.context_sha256,
            "controlled": selected.controlled,
            "head": selected.head,
            "phase": selected.phase,
            "operation_id": selected.operation_id,
            "release_digest": selected.release_digest,
            "request_sha256": selected.request_sha256,
            "readers": [
                {
                    key: (
                        list(item)
                        if isinstance(item, tuple)
                        else dict(item)
                        if isinstance(item, Mapping)
                        else item
                    )
                    for key, item in row.items()
                }
                for row in selected.readers
            ],
        }

    def reader_snapshot(self, channel_id: str, *, deadline_ns: int) -> dict[str, Any]:
        """Observe one immutable loaded view without waiting beyond its budget."""
        if not self._fence.acquire(
            timeout=self._remaining_attempt_seconds(deadline_ns)
        ):
            raise NativeEgressError("egress_attempt_deadline")
        try:
            self._remaining_attempt_seconds(deadline_ns)
            return self._reader_snapshot(channel_id)
        finally:
            self._fence.release()

    def select_readers(
        self,
        value: Mapping[str, Any],
        *,
        request_sha256: str,
        deadline_ns: int,
        selection_authorization: Callable[[], AbstractContextManager[None]]
        | None = None,
        recovery_roster_sha256: str | None = None,
    ) -> dict[str, Any]:
        """CAS controller observations under the actual physical-write fence.

        The authenticated owner service supplies the request digest; this is
        neither a peer API nor a claim to have performed remote qualification.
        Revocation reserves this operation until selection, preventing another
        operation from enabling an old generation between revoke and mutation.
        """
        fields = {
            "process_instance_id",
            "channel_id",
            "expected_head",
            "operation_id",
            "release_digest",
            "phase",
            "readers",
        }
        typed = (
            isinstance(value, Mapping) and value.get("schema") == READER_CONTROL_SCHEMA
        )
        if typed:
            fields.add("schema")
        if isinstance(value, Mapping) and "effect_not_after_ms" in value:
            if (
                not typed
                or value.get("phase") != "select"
                or type(value["effect_not_after_ms"]) is not int
                or not 0 < value["effect_not_after_ms"] < 2**53
            ):
                raise NativeEgressError("reader_selection_invalid")
            fields.add("effect_not_after_ms")
        if not isinstance(value, Mapping) or set(value) != fields:
            raise NativeEgressError("reader_selection_invalid")
        if not _valid_text(value["channel_id"], maximum=128) or not isinstance(
            value["process_instance_id"], str
        ):
            raise NativeEgressError("reader_selection_invalid")
        for field in ("expected_head", "release_digest"):
            if (
                not isinstance(value[field], str)
                or _SHA256.fullmatch(value[field]) is None
            ):
                raise NativeEgressError("reader_selection_invalid")
        if (
            not isinstance(request_sha256, str)
            or _SHA256.fullmatch(request_sha256) is None
        ):
            raise NativeEgressError("reader_selection_invalid")
        try:
            if str(uuid.UUID(value["operation_id"])) != value["operation_id"]:
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            raise NativeEgressError("reader_selection_invalid") from None
        if (
            value["phase"] not in ("revoke", "select")
            or not isinstance(value["readers"], list)
            or len(value["readers"]) > 256
        ):
            raise NativeEgressError("reader_selection_invalid")
        if value["phase"] == "revoke" and value["readers"]:
            raise NativeEgressError("reader_selection_invalid")
        reader_fields = {
            "being_ref",
            "embodiment_id",
            "credential_id",
            "incarnation_id",
            "authority_manifest_hash",
            "receiving_selection_sha256",
            "loaded_view_sha256",
            "expires_at_ms",
            "wire_read",
            "authority_epochs",
        }
        readers = []
        for row in value["readers"]:
            fields = (
                reader_fields - {"expires_at_ms"} | {"schema", "validity"}
                if typed
                else reader_fields
            )
            if not isinstance(row, Mapping) or set(row) != fields:
                raise NativeEgressError("reader_selection_invalid")
            if typed and row["schema"] != READER_VALIDITY_SCHEMA:
                raise NativeEgressError("reader_selection_invalid")
            if any(
                not _valid_text(row[key], maximum=256)
                for key in (
                    "being_ref",
                    "embodiment_id",
                    "credential_id",
                    "incarnation_id",
                )
            ) or any(
                not isinstance(row[key], str) or _SHA256.fullmatch(row[key]) is None
                for key in (
                    "authority_manifest_hash",
                    "receiving_selection_sha256",
                    "loaded_view_sha256",
                )
            ):
                raise NativeEgressError("reader_selection_invalid")
            try:
                validity = _reader_validity(row)
            except (ValueError, KeyError):
                raise NativeEgressError("reader_selection_invalid") from None
            for key in ("wire_read", "authority_epochs"):
                entries = row[key]
                if (
                    not isinstance(entries, list)
                    or not 1 <= len(entries) <= 256
                    or any(not isinstance(item, str) for item in entries)
                    or entries != sorted(set(entries))
                ):
                    raise NativeEgressError("reader_selection_invalid")
            supported_wires = {
                "dm.tribe.conversation/v1",
                "dm.tribe.direct-conversation/v1",
            }
            if typed:
                supported_wires.add("dm.tribe.recovery-conversation/v1")
            if not set(row["wire_read"]) <= supported_wires or any(
                _SHA256.fullmatch(item) is None for item in row["authority_epochs"]
            ):
                raise NativeEgressError("reader_selection_invalid")
            if row["authority_manifest_hash"] not in row["authority_epochs"]:
                raise NativeEgressError("reader_selection_invalid")
            readers.append(
                {
                    **row,
                    "wire_read": list(row["wire_read"]),
                    "authority_epochs": list(row["authority_epochs"]),
                    **({"validity": validity} if typed else {}),
                }
            )
        identities = [(row["being_ref"], row["embodiment_id"]) for row in readers]
        if identities != sorted(set(identities)):
            raise NativeEgressError("reader_selection_invalid")
        # Freeze the validated command before waiting for a physical writer.
        value = {**value, "readers": readers}
        command_sha256 = _digest(canonical_bytes(value))
        if not self._fence.acquire(
            timeout=self._remaining_attempt_seconds(deadline_ns)
        ):
            raise NativeEgressError("egress_attempt_deadline")
        try:
            self._remaining_attempt_seconds(deadline_ns)
            with ExitStack() as selection_scope:
                if selection_authorization is not None:
                    selection_scope.enter_context(selection_authorization())
                self._remaining_attempt_seconds(deadline_ns)
                return self._select_readers_locked(
                    value,
                    readers,
                    command_sha256,
                    request_sha256,
                    recovery_roster_sha256,
                    deadline_ns,
                )
        finally:
            self._fence.release()

    def _select_readers_locked(
        self,
        value: Mapping[str, Any],
        readers: list[dict[str, Any]],
        command_sha256: str,
        request_sha256: str,
        recovery_roster_sha256: str | None = None,
        deadline_ns: int | None = None,
    ) -> dict[str, Any]:
        """Called only with the physical fence and optional roster view held."""
        current = self._reader_snapshot(value["channel_id"])
        previous = self._reader_selections[value["channel_id"]]
        if value["process_instance_id"] != self._reader_instance_id:
            raise NativeEgressError("reader_process_conflict")
        if request_sha256 == previous.request_sha256:
            if command_sha256 != previous.control_sha256:
                raise NativeEgressError("reader_request_conflict")
            return current
        effect_expiry = value.get("effect_not_after_ms")
        if effect_expiry is not None:
            # Observe monotonic BEFORE wall time: scheduling between samples
            # can shorten this fixed horizon, never restart its duration.
            started_ns = time.monotonic_ns()
            remaining_ms = effect_expiry - self._clock()
            if remaining_ms <= 0:
                raise ReaderSelectionAuthorityExpired()
            effect_deadline = started_ns + remaining_ms * 1_000_000
            deadline_ns = (
                min(deadline_ns, effect_deadline)
                if deadline_ns is not None
                else effect_deadline
            )
        if value["expected_head"] != previous.head:
            raise NativeEgressError("reader_selection_conflict")
        same_operation = (value["operation_id"], value["release_digest"]) == (
            previous.operation_id,
            previous.release_digest,
        )
        if previous.phase == "revoke" and not same_operation:
            raise NativeEgressError("reader_operation_conflict")
        if value["phase"] == "select" and (
            previous.phase != "revoke" or not same_operation
        ):
            raise NativeEgressError("reader_revocation_required")
        if any(
            not validity_contains(_reader_validity(row), self._clock())
            for row in readers
        ):
            raise NativeEgressError("reader_selection_expired")
        candidate = _ReaderSelection(
            context_sha256=previous.context_sha256,
            controlled=previous.controlled,
            head=_digest(
                canonical_bytes([previous.head, request_sha256, command_sha256])
            ),
            phase=value["phase"],
            operation_id=value["operation_id"],
            release_digest=value["release_digest"],
            request_sha256=request_sha256,
            control_sha256=command_sha256,
            readers=tuple(_freeze_reader(row) for row in readers),
            version=2 if value.get("schema") == READER_CONTROL_SCHEMA else 1,
        )
        recovery = self._reader_recovery.get(value["channel_id"])
        if effect_expiry is not None and self._clock() >= effect_expiry:
            raise ReaderSelectionAuthorityExpired()
        if deadline_ns is not None:
            self._remaining_attempt_seconds(deadline_ns)
        if recovery is not None:
            document = {
                "action": "control",
                "binding_sha256": recovery["binding_sha256"],
                "boot": recovery["boot"],
                "command": dict(value),
                "request_sha256": request_sha256,
                "roster_sha256": recovery_roster_sha256,
            }
            try:
                recovery["latest"] = recovery["append"](
                    value["channel_id"],
                    recovery["latest"],
                    document,
                    deadline_ns=deadline_ns,
                )
            except ReaderSelectionAuthorityExpired:
                # The persistence primitive confirms rollback before raising.
                # This refusal is not an uncertain commit or a new reservation.
                raise
            except Exception as failure:
                diagnostic = _recovery_failure("control-persistence", failure)
                if recovery.get("failure") != diagnostic:
                    import logging

                    logging.getLogger(__name__).warning(
                        "reader_control_persistence_failure stage=%s code=%s",
                        diagnostic["stage"],
                        diagnostic["code"],
                    )
                recovery["failure"] = diagnostic
                # Commit may have succeeded before its result was lost. Reconcile
                # that exact command, never append a new operation to hide it.
                retained = None
                with suppress(Exception):
                    retained = recovery["load"](
                        value["channel_id"], deadline_ns=deadline_ns
                    )
                if retained is not None and all(
                    retained.get(key) == item for key, item in document.items()
                ):
                    recovery["latest"] = retained
                else:
                    # Reserve the attempted operation, not an invented revoke
                    # for the previously selected operation. Its exact retry
                    # must remain possible if persistence failed before commit.
                    self._reader_selections[value["channel_id"]] = replace(
                        previous,
                        phase="revoke",
                        readers=(),
                        operation_id=value["operation_id"],
                        release_digest=value["release_digest"],
                        request_sha256=None,
                        control_sha256=None,
                    )
                    recovery["status"] = "persistence-uncertain"
                    raise NativeEgressError(
                        "reader_recovery_persistence_uncertain"
                    ) from None
            recovery["status"] = "selected" if readers else "disabled"
            recovery.pop("failure", None)
        self._reader_selections[value["channel_id"]] = candidate
        return self._reader_snapshot(value["channel_id"])

    def initialize_reader_recovery(
        self,
        channel_id: str,
        *,
        binding: Mapping[str, Any],
        boot: Mapping[str, Any],
        load: Callable[..., dict[str, Any] | None],
        append: Callable[..., dict[str, Any]],
        authorization: Callable[..., AbstractContextManager[None]],
        compatible_binding: Callable[[dict[str, Any]], bool] | None = None,
        deadline_ns: int | None = None,
    ) -> None:
        """One bounded startup restoration, before workers/listeners exist.

        This is not request replay or renewed qualification. Only the latest
        signed local intent, qualified compatible boot, roster and original
        expiry qualify.
        Every live control subsequently persists through the same physical fence.
        """
        with self._fence:
            if channel_id in self._reader_recovery:
                if not self._reader_recovery[channel_id]["startup_complete"]:
                    raise NativeEgressError("reader_recovery_startup_uncertain")
                return
            previous = self._reader_selections[channel_id]
            if previous.phase != "unselected" or not previous.controlled:
                raise NativeEgressError("reader_recovery_startup_required")
            state: dict[str, Any] = {
                "binding_sha256": _digest(canonical_bytes(binding)),
                "boot": json.loads(canonical_bytes(boot)),
                "append": append,
                "load": load,
                "latest": None,
                "status": "unselected",
                "startup_complete": False,
            }
            self._reader_recovery[channel_id] = state
            # Startup authenticates the complete retained chain twice plus the
            # current roster. It shares the caller's finite readiness envelope;
            # ordinary request/control deadlines and credential validity do not
            # change. No phase renews this deadline.
            maximum = time.monotonic_ns() + READER_STARTUP_TIMEOUT_NS
            if deadline_ns is None:
                deadline_ns = maximum
            elif type(deadline_ns) is not int:
                raise NativeEgressError("reader_recovery_deadline_invalid")
            else:
                deadline_ns = min(deadline_ns, maximum)
            stage = "load"
            try:
                if time.monotonic_ns() >= deadline_ns:
                    raise ValueError("reader_journal_deadline_expired")
                latest = load(channel_id, deadline_ns=deadline_ns)
                state["latest"] = latest
                if time.monotonic_ns() >= deadline_ns:
                    raise ValueError("reader_journal_deadline_expired")
                if latest is None:
                    state["startup_complete"] = True
                    return
                # Rebounds retain their original command and fixed reader vector;
                # they do not search backwards for an eligible control.
                command = latest["command"]
                if (
                    latest["action"] == "invalidate"
                    or command["phase"] != "select"
                    or not command["readers"]
                ):
                    state["status"] = "disabled"
                    state["startup_complete"] = True
                    return
                same_binding = latest["binding_sha256"] == state["binding_sha256"]
                if not same_binding and compatible_binding is not None:
                    same_binding = compatible_binding(latest)
                if (
                    not same_binding
                    or not isinstance(latest["roster_sha256"], str)
                    or any(
                        not validity_contains(_reader_validity(row), self._clock())
                        for row in command["readers"]
                    )
                ):
                    raise NativeEgressError("reader_recovery_incompatible")
                stage = "authorize"
                with authorization(
                    latest["roster_sha256"],
                    **(
                        {"readers": command["readers"]}
                        if latest["schema"] == "dm.receiving.reader-control-record/v2"
                        else {}
                    ),
                ):
                    stage = "append"
                    rebound = append(
                        channel_id,
                        latest,
                        {
                            **{
                                key: latest[key]
                                for key in (
                                    "binding_sha256",
                                    "command",
                                    "request_sha256",
                                    "roster_sha256",
                                )
                            },
                            "action": "rebound",
                            "binding_sha256": state["binding_sha256"],
                            "boot": state["boot"],
                        },
                        deadline_ns=deadline_ns,
                    )
                    state["latest"] = rebound
                    if time.monotonic_ns() >= deadline_ns:
                        raise ValueError("reader_journal_deadline_expired")
                    # New process/head, historical request and reader proof kept
                    # separately. Old-process RPCs still fail their process CAS.
                    self._reader_selections[channel_id] = replace(
                        previous,
                        phase="select",
                        operation_id=command["operation_id"],
                        release_digest=command["release_digest"],
                        head=_digest(canonical_bytes([previous.head, rebound])),
                        readers=tuple(
                            _freeze_reader(row) for row in command["readers"]
                        ),
                        version=2
                        if command.get("schema") == READER_CONTROL_SCHEMA
                        else 1,
                    )
                    state["latest"] = rebound
                    state["status"] = "recovered"
                    state["startup_complete"] = True
            except Exception as failure:
                # Consuming incompatibility prevents a later return to an older
                # generation from resurrecting its formerly positive intent.
                state["status"] = "recovery-unavailable"
                latest = state["latest"]
                incompatible = isinstance(failure, ValueError) and str(failure) in {
                    "reader_recovery_incompatible",
                    "reader_roster_conflict",
                    "reader_validity_conflict",
                }
                if latest is not None and incompatible:
                    try:
                        state["latest"] = append(
                            channel_id,
                            latest,
                            {
                                **{
                                    key: latest[key]
                                    for key in (
                                        "binding_sha256",
                                        "command",
                                        "request_sha256",
                                        "roster_sha256",
                                    )
                                },
                                "action": "invalidate",
                                "boot": state["boot"],
                            },
                            deadline_ns=deadline_ns,
                        )
                        state["startup_complete"] = True
                        state["status"] = "invalidated"
                    except Exception as invalidation_failure:
                        state["status"] = "persistence-uncertain"
                        error = NativeEgressError(
                            "reader_recovery_invalidation_uncertain"
                        )
                        error.recovery_failure = _recovery_failure(
                            "invalidate", invalidation_failure
                        )
                        raise error from None
                else:
                    # Do not serve with an unknown/stale durable head: even a
                    # subsequent explicit revoke would be unable to CAS it.
                    # Preserve intent and let the existing service restart retry.
                    error = NativeEgressError("reader_recovery_startup_uncertain")
                    error.recovery_failure = _recovery_failure(stage, failure)
                    raise error from None

    def reader_recovery_status(self, channel_id: str) -> dict[str, Any]:
        state = self._reader_recovery.get(channel_id)
        latest = None if state is None else state["latest"]
        readers = [] if latest is None else latest["command"]["readers"]
        finite = [
            value["not_after_ms"]
            for row in readers
            if (value := _reader_validity(row))["mode"] == "finite"
        ]
        expiry = min(finite, default=None)
        status = "unavailable" if state is None else state["status"]
        if (
            status in {"selected", "recovered"}
            and expiry is not None
            and self._clock() >= expiry
        ):
            status = "expired"
        return {
            "supported": state is not None,
            "state": status,
            "eligible_until_ms": expiry,
            "revision": None if latest is None else latest["revision"],
            "record_sha256": None
            if latest is None
            else _digest(canonical_bytes(latest)),
        }

    def reader_ready(
        self,
        channel_id: str,
        row: Mapping[str, Any],
        *,
        required_wire: str | None = None,
        required_authority_epochs: tuple[str, ...] = (),
    ) -> bool:
        """Read an immutable projection; actual writes already hold the fence."""
        selected = self._reader_selections.get(channel_id)
        if selected is None or self._reader_instance_pid != os.getpid():
            return False
        return selected.phase == "select" and any(
            all(
                reader[key] == row.get(key)
                for key in ("being_ref", "embodiment_id", "credential_id")
            )
            and validity_contains(_reader_validity(reader), self._clock())
            and (required_wire is None or required_wire in reader["wire_read"])
            and all(
                epoch in reader["authority_epochs"]
                for epoch in required_authority_epochs
            )
            for reader in selected.readers
        )

    @property
    def installation_digest(self) -> str:
        if self._installation_digest is None:
            raise NativeEgressError("egress_recovery_unavailable")
        return self._installation_digest

    @property
    def owner_actor(self) -> str:
        if self._owner_actor is None:
            raise NativeEgressError("egress_recovery_unavailable")
        return self._owner_actor

    @property
    def mirror_sibling_conversations(self) -> bool:
        """Derived from the verified owner disclosure, never from an RPC flag."""
        return self._mirror_sibling_conversations

    def selects_private_sibling(
        self, path_id: str, embodiments: tuple[str, str]
    ) -> bool:
        return (
            path_id in SIBLING_CONVERSATION_PATHS
            and frozenset(embodiments) in self._private_siblings
        )

    def private_sibling_addressee(
        self, sender: str, addressees: Sequence[str]
    ) -> str | None:
        if len(addressees) == 1 and self.selects_private_sibling(
            "peer-converse-request", (sender, addressees[0])
        ):
            return addressees[0]
        return None

    def mixed_private_sibling_audience(
        self, sender: str, addressees: list[str]
    ) -> bool:
        return len(addressees) > 1 and any(
            frozenset((sender, addressee)) in self._private_siblings
            for addressee in addressees
        )

    @property
    def release_enabled(self) -> bool:
        """True only for an owner-installed or explicit synthetic transport."""

        return self._transport is not None

    @property
    def catalog_mode(self) -> Literal["validate", "migrate", "synthetic"]:
        """Expose the immutable composition mode to trusted offline orchestration."""

        return self._catalog_mode

    def registered_catalog_ids(self) -> frozenset[str]:
        """Return identifiers only; paths and native locators remain private."""

        return frozenset(self._catalogs)

    def register_catalog(
        self,
        *,
        catalog_id: str,
        path: Path,
        resolve: NativeResolver,
        authorize: CurrentAuthority,
    ) -> None:
        """Register one authoritative catalog and provision its owned echo subset.

        Production callers invoke this only while holding the owner runtime lock,
        before listeners are bound.  Fresh synthetic catalogs use the same path.
        Existing incompatible catalogs fail closed; no row is repaired or reset.
        """

        if (
            self._registry_closed
            or not _valid_text(catalog_id, maximum=128)
            or not callable(resolve)
            or not callable(authorize)
        ):
            raise NativeEgressError("egress_catalog_invalid")
        absolute = path.absolute()
        existing = self._catalogs.get(catalog_id)
        if existing is not None:
            try:
                identity = self._path_identity(absolute)
            except OSError:
                raise NativeEgressError("egress_catalog_invalid") from None
            if existing.path != absolute and (
                existing.path.exists() or existing.identity != identity
            ):
                raise NativeEgressError("egress_catalog_invalid")
            self._catalogs[catalog_id] = _Catalog(
                catalog_id=catalog_id,
                path=absolute,
                identity=identity,
                resolve=resolve,
                authorize=authorize,
            )
            return
        if any(item.path == absolute for item in self._catalogs.values()):
            raise NativeEgressError("egress_catalog_invalid")
        self._catalogs[catalog_id] = _Catalog(
            catalog_id=catalog_id,
            path=absolute,
            identity=self._path_identity(absolute),
            resolve=resolve,
            authorize=authorize,
        )

    def register_path(self, path_id: str, catalog_id: str) -> None:
        if (
            self._registry_closed
            or path_id not in PEER_EGRESS_PATHS
            or catalog_id not in self._catalogs
        ):
            raise NativeEgressError("egress_path_registry_invalid")
        self._paths.setdefault(path_id, set()).add(catalog_id)
        catalog = self._catalogs[catalog_id]
        self._prepare_catalog(catalog.path, catalog_id)

    def _prepare_catalog(self, path: Path, catalog_id: str) -> None:
        if self._catalog_mode == "synthetic":
            self._provision(path, catalog_id, reconcile=False)
        elif self._catalog_mode == "validate":
            self._validate_catalog(path, catalog_id)

    def migrate_catalog(self, *, catalog_id: str, path: Path, version: int) -> None:
        """Explicitly install one versioned visibility journal under owner lock."""

        if (
            self._catalog_mode != "migrate"
            or self._registry_closed
            or version != VISIBILITY_SCHEMA_VERSION
        ):
            raise NativeEgressError("egress_migration_not_authorized")
        absolute = path.absolute()
        catalog = self._catalogs.get(catalog_id)
        if catalog is None or catalog.path != absolute:
            raise NativeEgressError("egress_migration_not_authorized")
        self._path_identity(absolute)
        self._preflight_migration(absolute, catalog_id)
        self._provision(absolute, catalog_id)

    def migrate_registered_catalogs(
        self,
        catalog_ids: frozenset[str] | None = None,
        *,
        version: int,
    ) -> None:
        """Migrate selected registered catalogs; each catalog retry is idempotent."""

        if (
            self._catalog_mode != "migrate"
            or self._registry_closed
            or version != VISIBILITY_SCHEMA_VERSION
        ):
            raise NativeEgressError("egress_migration_not_authorized")
        selected = frozenset(self._catalogs) if catalog_ids is None else catalog_ids
        if not selected <= self._catalogs.keys():
            raise NativeEgressError("egress_migration_not_authorized")
        for catalog_id in sorted(selected):
            catalog = self._catalogs[catalog_id]
            self._preflight_migration(catalog.path, catalog_id)
        for catalog_id in sorted(selected):
            catalog = self._catalogs[catalog_id]
            self._provision(catalog.path, catalog_id)

    def adopt_closed_visibility_catalogs(self, *, version: int) -> None:
        """Explicit owner-locked closed-to-signed storage authentication adoption.

        Validate all catalogs before changing any. Each catalog transaction is
        atomic and retries accept only the original closed key or this exact new
        installation key. No policy, native operation or echo attempt is rebound.
        """
        if (
            self._catalog_mode != "migrate"
            or self._registry_closed
            or version != VISIBILITY_SCHEMA_VERSION
            or self._installation_digest is None
            or self._owner_actor is None
            or self._verify_owner_binding is None
            or (self._transport is None and not self._private_siblings)
            or self._proof_key == b"\0" * 32
        ):
            raise NativeEgressError("egress_migration_not_authorized")
        prior = closed_visibility(clock=self._clock)

        def validate(
            database: sqlite3.Connection, catalog_id: str
        ) -> EchoJournal | None:
            try:
                journal = self._validate_visibility_schema(
                    database, catalog_id, allow_legacy=True
                )
            except NativeEgressError:
                journal = prior._validate_visibility_schema(
                    database, catalog_id, allow_legacy=True
                )
                self._reconcile_catalog(database, catalog_id, journal)
                for row in database.execute(
                    "SELECT echo_operation_id,echo_binding_digest "
                    "FROM mandatory_egress_operations"
                ).fetchall():
                    record = journal._load(str(row[0]), str(row[1]))
                    if record["binding"]["policy"] != prior._policy:
                        raise NativeEgressError("egress_catalog_invalid") from None
                return journal
            self._reconcile_catalog(database, catalog_id, journal)
            return None

        # Registration never acquires authority: the daemon owns the runtime
        # lock and verified installation before this offline command is invoked.
        for catalog_id, catalog in sorted(self._catalogs.items()):
            self._path_identity(catalog.path)
            database = sqlite3.connect(catalog.path.as_uri() + "?mode=ro", uri=True)
            try:
                database.row_factory = sqlite3.Row
                if tuple(database.execute("PRAGMA integrity_check").fetchone()) != (
                    "ok",
                ):
                    raise NativeEgressError("egress_catalog_invalid")
                validate(database, catalog_id)
            finally:
                database.close()
        for catalog_id, catalog in sorted(self._catalogs.items()):
            with self._database(catalog) as database:
                database.execute("BEGIN IMMEDIATE")
                try:
                    journal = validate(database, catalog_id)
                    if journal is not None:
                        journal.reauthenticate(self._proof_key)
                    self._upgrade_visibility_schema(database)
                    self._reconcile_catalog(
                        database,
                        catalog_id,
                        self._validate_visibility_schema(database, catalog_id),
                    )
                    database.commit()
                except BaseException:
                    database.rollback()
                    raise

    def validate_registered_catalogs(
        self, catalog_ids: frozenset[str] | None = None
    ) -> None:
        """Read-only validation and history reconciliation for owner ceremonies."""

        selected = frozenset(self._catalogs) if catalog_ids is None else catalog_ids
        if self._registry_closed or not selected <= self._catalogs.keys():
            raise NativeEgressError("egress_catalog_invalid")
        for catalog_id in sorted(selected):
            catalog = self._catalogs[catalog_id]
            self._validate_catalog(catalog.path, catalog_id)

    def observe_loaded_binding(self) -> dict[str, Any]:
        """Actual boot binding, separating pending preparation from validation."""
        validated = self.catalog_mode != "migrate"
        if validated:
            self.validate_registered_catalogs()
        # Supported owner preparation composes stores before its explicit
        # catalog migration. Preserve that stage as pending, never readiness.
        return {
            "schema": "dm.visibility.loaded-binding/v1",
            "catalog_mode": self.catalog_mode,
            "release_enabled": self.release_enabled,
            "installation_sha256": self._installation_digest,
            "policy_sha256": _digest(canonical_bytes(self._policy)),
            "catalog_schema_version": VISIBILITY_SCHEMA_VERSION if validated else None,
            "catalog_validation": "validated" if validated else "pending",
            "catalogs": {
                catalog_id: _digest(canonical_bytes(str(catalog.path)))
                for catalog_id, catalog in sorted(self._catalogs.items())
            },
        }

    def validate_registry(self, enabled_paths: set[str]) -> None:
        if (
            not enabled_paths <= PEER_EGRESS_PATHS
            or set(self._paths) != enabled_paths
            or any(not self._paths[path] for path in enabled_paths)
        ):
            raise NativeEgressError("egress_path_registry_incomplete")
        if self._catalog_mode != "synthetic":
            for catalog_id, catalog in sorted(self._catalogs.items()):
                registered = frozenset(
                    path_id
                    for path_id, catalog_ids in self._paths.items()
                    if catalog_id in catalog_ids
                )
                try:
                    database = sqlite3.connect(
                        catalog.path.as_uri() + "?mode=ro&immutable=1", uri=True
                    )
                    try:
                        expected = self._authoritative_paths(database)
                    finally:
                        database.close()
                except NativeEgressError:
                    raise
                except Exception:
                    raise NativeEgressError("egress_path_registry_incomplete") from None
                if registered != expected:
                    raise NativeEgressError("egress_path_registry_incomplete")
                self._validate_catalog(catalog.path, catalog_id)
        self._validated_paths = frozenset(enabled_paths)
        self._registry_closed = True

    def worker_started(self) -> None:
        with self._worker_lock:
            if self._worker_state != "stopped":
                raise NativeEgressError("egress_worker_already_started")
            self._worker_state = "running"

    def worker_succeeded(self) -> None:
        with self._worker_lock:
            if self._worker_state == "stopped":
                raise NativeEgressError("egress_worker_not_started")
            self._worker_state = "running"

    def worker_failed(self) -> None:
        with self._worker_lock:
            if self._worker_state == "stopped":
                raise NativeEgressError("egress_worker_not_started")
            self._worker_state = "degraded"
            self._worker_failures += 1

    def worker_stopped(self) -> None:
        with self._worker_lock:
            self._worker_state = "stopped"

    @contextmanager
    def attempt_budget(self, deadline_ns: int) -> Iterator[None]:
        """Inherit one elapsed budget without holding storage across network I/O."""
        inherited = self._attempt_deadline.get()
        if inherited is not None:
            deadline_ns = min(inherited, deadline_ns)
        self._remaining_attempt_seconds(deadline_ns)
        token = self._attempt_deadline.set(deadline_ns)
        try:
            yield
        finally:
            self._attempt_deadline.reset(token)

    @contextmanager
    def local_storage(self, *, deadline_ns: int | None = None) -> Iterator[int | None]:
        """Order local catalog access with release, without a second lock order.

        Native resolution and reader-control persistence reenter this fence.
        Never keep this scope around connection setup or response reads.
        """
        inherited = self._attempt_deadline.get()
        if inherited is not None:
            deadline_ns = (
                inherited if deadline_ns is None else min(inherited, deadline_ns)
            )
        token = self._attempt_deadline.set(deadline_ns)
        acquired = False
        try:
            if deadline_ns is None:
                acquired = self._fence.acquire()
            else:
                acquired = self._fence.acquire(
                    timeout=self._remaining_attempt_seconds(deadline_ns)
                )
                if not acquired:
                    raise NativeEgressError("egress_attempt_deadline")
                self._remaining_attempt_seconds(deadline_ns)
            yield deadline_ns
        finally:
            if acquired:
                self._fence.release()
            self._attempt_deadline.reset(token)

    @contextmanager
    def _database(self, catalog: _Catalog) -> Iterator[sqlite3.Connection]:
        # Bound records and controller catalogs can share one SQLite file.
        # Guard reads through close too: DELETE-journal readers obstruct commit.
        with self.local_storage(), self._open_database(catalog) as database:
            yield database

    @contextmanager
    def _publication_database(self, catalog: _Catalog) -> Iterator[sqlite3.Connection]:
        # Open/configure under the storage guard, then release it during HTTP.
        context = self._open_database(catalog)
        with self.local_storage():
            database = context.__enter__()
        try:
            yield database
        except BaseException as failure:
            # Cleanup retains ownership even when its elapsed budget expired.
            with self._fence:
                suppressed = context.__exit__(
                    type(failure), failure, failure.__traceback__
                )
            if not suppressed:
                raise
        else:
            with self._fence:
                context.__exit__(None, None, None)

    @contextmanager
    def _open_database(self, catalog: _Catalog) -> Iterator[sqlite3.Connection]:
        database: sqlite3.Connection | None = None
        try:
            deadline = self._attempt_deadline.get()
            if deadline is not None:
                self._remaining_attempt_seconds(deadline)
            # SQLite's timeout is per statement, not an aggregate deadline.
            # Bounded release never waits on this controller's busy databases.
            timeout = 30.0 if deadline is None else 0.0
            database = sqlite3.connect(
                catalog.path, isolation_level=None, timeout=timeout
            )
            database.row_factory = sqlite3.Row
            mode = database.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            database.execute("PRAGMA synchronous=FULL")
            if (
                str(mode).lower() != "delete"
                or database.execute("PRAGMA synchronous").fetchone()[0] != 2
            ):
                raise NativeEgressError("egress_storage_unavailable")
            yield database
        except sqlite3.Error as exception:
            if getattr(exception, "sqlite_errorcode", 0) & 0xFF in {
                sqlite3.SQLITE_BUSY,
                sqlite3.SQLITE_LOCKED,
            }:
                raise NativeEgressError("egress_storage_busy") from None
            raise NativeEgressError("egress_storage_unavailable") from None
        finally:
            if database is not None:
                try:
                    database.close()
                except sqlite3.Error:
                    raise NativeEgressError("egress_storage_unavailable") from None

    @staticmethod
    def _schema_tokens(sql: str) -> list[str]:
        return re.findall(r"'(?:''|[^'])*'|\w+|[^\s]", sql)

    @staticmethod
    def _table_names(database: sqlite3.Connection) -> set[str]:
        return {
            str(row[0])
            for row in database.execute(
                "SELECT name FROM sqlite_schema WHERE type='table'"
            ).fetchall()
        }

    def _upgrade_visibility_schema(self, database: sqlite3.Connection) -> None:
        """Only explicit preflighted owner migration may change the catalog."""
        previous = database.execute(
            "SELECT sql FROM sqlite_schema WHERE name='mandatory_egress_operations'"
        ).fetchone()
        if previous and self._schema_tokens(str(previous[0])) == self._schema_tokens(
            LEGACY_OPERATION_TABLE_SQL
        ):
            database.execute(
                "ALTER TABLE mandatory_egress_operations "
                "ADD COLUMN retirement_json TEXT"
            )
        if (
            database.execute(
                "SELECT 1 FROM sqlite_schema WHERE name='mandatory_egress_pending'"
            ).fetchone()
            is None
        ):
            database.execute(OPERATION_INDEX_SQL)

    def _validate_visibility_schema(
        self,
        database: sqlite3.Connection,
        catalog_id: str,
        *,
        allow_legacy: bool = False,
    ) -> EchoJournal:
        names = self._table_names(database)
        expected_names = {
            "mandatory_egress_operations",
            "echo_v2_catalog",
            "echo_v2_obligations",
        }
        visibility_names = {
            name
            for name in names
            if name.startswith("mandatory_egress_") or name.startswith("echo_v2_")
        }
        if visibility_names != expected_names:
            raise NativeEgressError("egress_catalog_invalid")
        row = database.execute(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?",
            ("mandatory_egress_operations",),
        ).fetchone()
        schemas = [OPERATION_TABLE_SQL]
        if allow_legacy:
            schemas.append(LEGACY_OPERATION_TABLE_SQL)
        if (
            row is None
            or row[0] is None
            or not any(
                self._schema_tokens(str(row[0])) == self._schema_tokens(sql)
                for sql in schemas
            )
        ):
            raise NativeEgressError("egress_catalog_invalid")
        if self._schema_tokens(str(row[0])) == self._schema_tokens(OPERATION_TABLE_SQL):
            index = database.execute(
                "SELECT sql FROM sqlite_schema WHERE type='index' "
                "AND name='mandatory_egress_pending'"
            ).fetchone()
            if index is None or self._schema_tokens(
                str(index[0])
            ) != self._schema_tokens(OPERATION_INDEX_SQL):
                raise NativeEgressError("egress_catalog_invalid")
        try:
            return EchoJournal(
                database,
                catalog_id=catalog_id,
                authentication_key=self._proof_key,
            )
        except EchoError as exception:
            raise NativeEgressError("egress_catalog_invalid") from exception

    @classmethod
    def _authoritative_paths(cls, database: sqlite3.Connection) -> frozenset[str]:
        names = cls._table_names(database)
        mappings = {
            "tribe_records": frozenset(
                {"tribe-message-request", "tribe-receipt-request"}
            ),
            "communication_egress_requests": frozenset({"route-provider-request"}),
            "peer_exchanges": frozenset(
                {
                    "peer-scope-response",
                    "peer-sync-response",
                    "peer-converse-response",
                }
            ),
            "messaging_transport_stages": frozenset(
                {"messaging-evidence-request", "messaging-message-request"}
            ),
            "inbox_requests": frozenset(
                {"messaging-evidence-result", "messaging-message-result"}
            ),
        }
        matches = [paths for table, paths in mappings.items() if table in names]
        if "peer_outbox" in names or "peer_outbox_carriers" in names:
            matches.append(
                frozenset(
                    {
                        "peer-scope-request",
                        "peer-sync-request",
                        "peer-converse-request",
                    }
                )
            )
        if len(matches) != 1:
            raise NativeEgressError("egress_catalog_invalid")
        return matches[0]

    def _native_history(
        self, database: sqlite3.Connection, catalog_id: str
    ) -> dict[str, _NativeHistory]:
        """Read the authoritative native operation inventory for one known store."""

        names = self._table_names(database)
        allowed_paths = {
            path_id
            for path_id, catalog_ids in self._paths.items()
            if catalog_id in catalog_ids
        }
        authoritative_paths = self._authoritative_paths(database)
        if not allowed_paths or not allowed_paths <= authoritative_paths:
            raise NativeEgressError("egress_catalog_invalid")
        histories: list[list[_NativeHistory]] = []
        if "tribe_records" in names:
            catalog = self._catalogs[catalog_id]
            entries = []
            for row in database.execute(
                "SELECT record_id FROM tribe_records WHERE kind='native' "
                "ORDER BY record_id"
            ):
                locator = str(row[0])
                # The resolver authenticates the signed record's locator,
                # request and historical recording epoch before returning bytes.
                native = catalog.resolve(locator)
                document = json.loads(native)
                paths = {
                    "dm.tribe.conversation/v1": "tribe-message-request",
                    "dm.tribe.direct-conversation/v1": "tribe-message-request",
                    "dm.tribe.recovery-conversation/v1": "tribe-message-request",
                    "dm.tribe.intake-result/v1": "tribe-receipt-request",
                }
                if document.get("schema") not in paths:
                    raise NativeEgressError("egress_historical_obligation_inconsistent")
                entries.append(
                    _NativeHistory(
                        operation_id=locator,
                        locator=locator,
                        native_sha256=_digest(native),
                        path_id=paths[document["schema"]],
                    )
                )
            histories.append(entries)
        if "communication_egress_requests" in names:
            histories.append(
                [
                    _NativeHistory(
                        operation_id=str(row[0]),
                        locator=str(row[0]),
                        native_sha256=self._verified_native_digest(row[1], row[2]),
                        path_id="route-provider-request",
                    )
                    for row in database.execute(
                        "SELECT attempt_id, request, request_sha256 "
                        "FROM communication_egress_requests ORDER BY attempt_id"
                    )
                ]
            )
        if "peer_outbox" in names:
            carrier_count = (
                database.execute(
                    "SELECT count(*) FROM peer_outbox_carriers"
                ).fetchone()[0]
                if "peer_outbox_carriers" in names
                else 0
            )
            if carrier_count:
                uncovered = database.execute(
                    "SELECT count(*) FROM peer_outbox AS logical "
                    "WHERE NOT EXISTS ("
                    "SELECT 1 FROM peer_outbox_carriers AS carrier "
                    "WHERE carrier.logical_request_id=logical.request_id)"
                ).fetchone()[0]
                if uncovered:
                    raise NativeEgressError("egress_historical_obligation_inconsistent")
                histories.append(
                    [
                        _NativeHistory(
                            operation_id=str(row[0]),
                            locator=str(row[0]),
                            native_sha256=self._verified_native_digest(row[1], row[2]),
                            path_id=str(row[3]),
                        )
                        for row in database.execute(
                            "SELECT egress_operation_id, request, request_sha256, "
                            "egress_path_id FROM peer_outbox_carriers "
                            "ORDER BY egress_operation_id"
                        )
                    ]
                )
            else:
                histories.append(
                    [
                        _NativeHistory(
                            operation_id=str(row[0]),
                            locator=str(row[0]),
                            native_sha256=self._verified_native_digest(row[1], row[2]),
                        )
                        for row in database.execute(
                            "SELECT request_id, request, request_sha256 "
                            "FROM peer_outbox ORDER BY request_id"
                        )
                    ]
                )
        if "peer_exchanges" in names:
            histories.append(
                [
                    _NativeHistory(
                        operation_id=str(row[0]),
                        locator=str(row[0]),
                        native_sha256=self._verified_native_digest(row[1], row[2]),
                        path_id=str(row[3]),
                    )
                    for row in database.execute(
                        "SELECT envelope_id, response, response_sha256, "
                        "egress_path_id FROM peer_exchanges WHERE state='responded' "
                        "ORDER BY envelope_id"
                    )
                ]
            )
        if "messaging_transport_stages" in names:
            histories.append(
                [
                    _NativeHistory(
                        operation_id=f"{row[1]}:{row[2]}",
                        locator="\0".join((str(row[0]), str(row[1]), str(row[2]))),
                        native_sha256=self._verified_native_digest(row[3], row[4]),
                        path_id=f"messaging-{row[2]}-request",
                    )
                    for row in database.execute(
                        "SELECT owner, send_id, phase, request, request_sha256 "
                        "FROM messaging_transport_stages ORDER BY owner, send_id, phase"
                    )
                ]
            )
        if "inbox_requests" in names:
            histories.append(
                [
                    _NativeHistory(
                        operation_id=str(row[0]),
                        locator=str(row[0]),
                        native_sha256=self._verified_native_digest(row[1], row[2]),
                        path_id=str(row[3]),
                    )
                    for row in database.execute(
                        "SELECT request_id, response, response_sha256, egress_path_id "
                        "FROM inbox_requests WHERE response IS NOT NULL "
                        "ORDER BY request_id"
                    )
                ]
            )
        if len(histories) != 1:
            raise NativeEgressError("egress_catalog_invalid")
        rows = histories[0]
        result = {row.operation_id: row for row in rows}
        if len(result) != len(rows):
            raise NativeEgressError("egress_historical_obligation_inconsistent")
        return result

    @staticmethod
    def _verified_native_digest(raw: Any, stored_digest: Any) -> str:
        if not isinstance(raw, bytes) or not isinstance(stored_digest, str):
            raise NativeEgressError("egress_historical_obligation_inconsistent")
        digest = _digest(raw)
        if digest != stored_digest:
            raise NativeEgressError("egress_historical_obligation_inconsistent")
        return digest

    def _reconcile_catalog(
        self,
        database: sqlite3.Connection,
        catalog_id: str,
        journal: EchoJournal,
    ) -> None:
        native = self._native_history(database, catalog_id)
        rows = database.execute(
            "SELECT * FROM mandatory_egress_operations ORDER BY operation_id"
        ).fetchall()
        operations = {str(row["operation_id"]): row for row in rows}
        if native.keys() - operations.keys():
            raise NativeEgressError("egress_historical_obligation_missing")
        if operations.keys() != native.keys() or len(operations) != len(rows):
            raise NativeEgressError("egress_historical_obligation_inconsistent")
        allowed_paths = self._authoritative_paths(database)
        echo_ids: set[str] = set()
        live_echo_ids: set[str] = set()
        for operation_id, history in native.items():
            row = operations[operation_id]
            path_id = str(row["path_id"])
            projection_raw = row["projection_json"]
            if (
                path_id not in allowed_paths
                or (history.path_id is not None and path_id != history.path_id)
                or str(row["locator"]) != history.locator
                or str(row["native_sha256"]) != history.native_sha256
                or not isinstance(projection_raw, bytes)
                or _digest(projection_raw) != row["projection_sha256"]
                or not isinstance(row["release_count"], int)
                or int(row["release_count"]) < 0
            ):
                raise NativeEgressError("egress_historical_obligation_inconsistent")
            try:
                projection = json.loads(projection_raw)
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise NativeEgressError(
                    "egress_historical_obligation_inconsistent"
                ) from None
            if not isinstance(projection, dict) or canonical_bytes(projection) != bytes(
                projection_raw
            ):
                raise NativeEgressError("egress_historical_obligation_inconsistent")
            expected_echo_id = str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"dm137:{catalog_id}:{path_id}:{operation_id}",
                )
            )
            echo_id = str(row["echo_operation_id"])
            if echo_id != expected_echo_id or echo_id in echo_ids:
                raise NativeEgressError("egress_historical_obligation_inconsistent")
            echo_ids.add(echo_id)
            if "retirement_json" in row.keys() and row["retirement_json"] is not None:  # noqa: SIM118
                self._retired_status(database, self._binding_from_row(catalog_id, row))
                continue
            live_echo_ids.add(echo_id)
            try:
                journal._load(echo_id, str(row["echo_binding_digest"]))
            except EchoError as exception:
                raise NativeEgressError(
                    "egress_historical_obligation_inconsistent"
                ) from exception
        retained_echo_ids = {
            str(row[0])
            for row in database.execute(
                "SELECT operation_id FROM echo_v2_obligations"
            ).fetchall()
        }
        if retained_echo_ids != live_echo_ids:
            raise NativeEgressError("egress_historical_obligation_inconsistent")

    def _preflight_migration(self, path: Path, catalog_id: str) -> None:
        """Prove every selected catalog is safe before any catalog receives DDL."""

        try:
            database = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
            try:
                database.row_factory = sqlite3.Row
                integrity = database.execute("PRAGMA integrity_check").fetchone()
                if integrity is None or tuple(integrity) != ("ok",):
                    raise NativeEgressError("egress_catalog_invalid")
                names = self._table_names(database)
                expected = {
                    "mandatory_egress_operations",
                    "echo_v2_catalog",
                    "echo_v2_obligations",
                }
                visibility_names = {
                    name
                    for name in names
                    if name.startswith("mandatory_egress_")
                    or name.startswith("echo_v2_")
                }
                if not visibility_names:
                    if self._native_history(database, catalog_id):
                        raise NativeEgressError("egress_historical_obligation_missing")
                    return
                if visibility_names != expected:
                    raise NativeEgressError("egress_catalog_invalid")
                journal = self._validate_visibility_schema(
                    database, catalog_id, allow_legacy=True
                )
                self._reconcile_catalog(database, catalog_id, journal)
            finally:
                database.close()
        except NativeEgressError:
            raise
        except Exception:
            raise NativeEgressError("egress_catalog_invalid") from None

    def _provision(
        self, path: Path, catalog_id: str, *, reconcile: bool = True
    ) -> None:
        try:
            database = sqlite3.connect(path, isolation_level=None, timeout=30)
            try:
                database.row_factory = sqlite3.Row
                database.execute("PRAGMA journal_mode=DELETE")
                database.execute("PRAGMA synchronous=FULL")
                database.execute("BEGIN IMMEDIATE")
                names = self._table_names(database)
                expected = {
                    "mandatory_egress_operations",
                    "echo_v2_catalog",
                    "echo_v2_obligations",
                }
                visibility_names = {
                    name
                    for name in names
                    if name.startswith("mandatory_egress_")
                    or name.startswith("echo_v2_")
                }
                if not visibility_names:
                    if reconcile and self._native_history(database, catalog_id):
                        raise NativeEgressError("egress_historical_obligation_missing")
                    EchoJournal.initialize(
                        database,
                        catalog_id=catalog_id,
                        authentication_key=self._proof_key,
                    )
                    database.execute(OPERATION_TABLE_SQL)
                elif visibility_names != expected:
                    raise NativeEgressError("egress_catalog_invalid")
                self._upgrade_visibility_schema(database)
                journal = self._validate_visibility_schema(database, catalog_id)
                if reconcile:
                    self._reconcile_catalog(database, catalog_id, journal)
                database.commit()
            except BaseException:
                if database.in_transaction:
                    database.rollback()
                raise
            finally:
                database.close()
        except NativeEgressError:
            raise
        except Exception:
            raise NativeEgressError("egress_catalog_invalid") from None

    def _validate_catalog(self, path: Path, catalog_id: str) -> None:
        """Validate schema and exact native-history coverage read-only."""

        try:
            uri = path.as_uri() + "?mode=ro&immutable=1"
            database = sqlite3.connect(uri, uri=True)
            try:
                database.row_factory = sqlite3.Row
                integrity = database.execute("PRAGMA integrity_check").fetchone()
                if integrity is None or tuple(integrity) != ("ok",):
                    raise NativeEgressError("egress_catalog_invalid")
                journal = self._validate_visibility_schema(database, catalog_id)
                self._reconcile_catalog(database, catalog_id, journal)
            finally:
                database.close()
        except NativeEgressError:
            raise
        except Exception:
            raise NativeEgressError("egress_catalog_invalid") from None

    def admit_in_transaction(
        self,
        database: sqlite3.Connection,
        *,
        catalog_id: str,
        path_id: str,
        operation_id: str,
        locator: str,
        native_bytes: bytes,
        projection: Mapping[str, Any],
        deadline_ms: int,
        authority_head: str,
        sibling_embodiments: tuple[str, str] | None = None,
    ) -> OperationBinding:
        """Atomically join one obligation to caller-owned authoritative state."""

        control = self._publication_control
        if control is None:
            return self._admit_in_transaction(
                database,
                catalog_id=catalog_id,
                path_id=path_id,
                operation_id=operation_id,
                locator=locator,
                native_bytes=native_bytes,
                projection=projection,
                deadline_ms=deadline_ms,
                authority_head=authority_head,
                sibling_embodiments=sibling_embodiments,
            )
        # New work is serialized with a pause or resume decision (#629 A).
        with control.boundary:
            return self._admit_in_transaction(
                database,
                catalog_id=catalog_id,
                path_id=path_id,
                operation_id=operation_id,
                locator=locator,
                native_bytes=native_bytes,
                projection=projection,
                deadline_ms=deadline_ms,
                authority_head=authority_head,
                sibling_embodiments=sibling_embodiments,
            )

    def _admit_in_transaction(
        self,
        database: sqlite3.Connection,
        *,
        catalog_id: str,
        path_id: str,
        operation_id: str,
        locator: str,
        native_bytes: bytes,
        projection: Mapping[str, Any],
        deadline_ms: int,
        authority_head: str,
        sibling_embodiments: tuple[str, str] | None = None,
    ) -> OperationBinding:
        if not database.in_transaction:
            raise NativeEgressError("egress_transaction_required")
        if (
            catalog_id not in self._catalogs
            or path_id not in PEER_EGRESS_PATHS
            or catalog_id not in self._paths.get(path_id, set())
            or not _valid_text(operation_id, maximum=128)
            or not _valid_text(locator, maximum=1024)
            or not isinstance(native_bytes, bytes)
            or not native_bytes
            or not isinstance(deadline_ms, int)
            or isinstance(deadline_ms, bool)
            or deadline_ms <= self._clock()
            or not _valid_text(authority_head, maximum=512)
        ):
            raise NativeEgressError("egress_operation_invalid")
        catalog = self._catalogs[catalog_id]
        if self._database_identity(database) != self._path_identity(catalog.path):
            raise NativeEgressError("egress_catalog_mismatch")
        projection_raw = _projection_bytes(projection)
        native_sha256 = _digest(native_bytes)
        projection_sha256 = _digest(projection_raw)
        echo_operation_id = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"dm137:{catalog_id}:{path_id}:{operation_id}",
            )
        )
        row = database.execute(
            "SELECT * FROM mandatory_egress_operations WHERE operation_id=?",
            (operation_id,),
        ).fetchone()
        if row is not None:
            existing = self._binding_from_row(catalog_id, row)
            if (
                existing.path_id != path_id
                or existing.locator != locator
                or existing.native_sha256 != native_sha256
                or existing.projection_sha256 != projection_sha256
                or existing.echo_operation_id != echo_operation_id
            ):
                raise NativeEgressError("egress_operation_conflict")
            return existing
        journal = EchoJournal(
            database,
            catalog_id=catalog_id,
            authentication_key=self._proof_key,
        )
        policy, transport = self._policy, self._transport
        if self._private_siblings and path_id in SIBLING_CONVERSATION_PATHS:
            if sibling_embodiments is None:
                raise NativeEgressError("egress_operation_invalid")
            private = self._private_siblings.get(frozenset(sibling_embodiments))
            if private is not None:
                policy, transport = private.policy, private.transport
        try:
            reference = None
            lookup = getattr(transport, "lookup_reference", None)
            if (
                policy["representation"] == "compact-text/v1"
                and projection["reply_to"] is not None
                and lookup is not None
            ):
                reference = lookup(projection["reply_to"])
            presentation = None
            if policy["representation"] == "compact-text/v1":
                resolve = self._presentation_resolver or (lambda value: value)
                presentation = {
                    "sender": resolve(projection["sender"]),
                    "recipients": [
                        resolve(value) for value in projection["recipients"]
                    ],
                }
                parent = projection["reply_to"]
                if parent is not None and "sender" in parent:
                    presentation["reply_sender"] = resolve(parent["sender"])

            def admit_echo() -> str:
                return journal.admit(
                    echo_operation_id,
                    dict(projection),
                    policy,
                    telegram_reference=reference,
                    presentation=presentation,
                    publication_not_after_ms=(
                        deadline_ms
                        if policy["schema"] == "daimon-visibility-policy/v3"
                        else None
                    ),
                )

            try:
                echo_digest = admit_echo()
            except EchoError as exception:
                if str(
                    exception
                ) != "echo_capacity" or not self._retire_publications_on(
                    database, catalog_id, limit=PUBLICATION_RETIREMENT_BATCH
                ):
                    raise
                echo_digest = admit_echo()

        except EchoError as exception:
            raise NativeEgressError(str(exception)) from None
        candidate = OperationBinding(
            catalog_id=catalog_id,
            path_id=path_id,
            operation_id=operation_id,
            locator=locator,
            native_sha256=native_sha256,
            projection_sha256=projection_sha256,
            echo_operation_id=echo_operation_id,
            echo_binding_digest=echo_digest,
            deadline_ms=deadline_ms,
            authority_head=authority_head,
        )
        database.execute(
            "INSERT INTO mandatory_egress_operations "
            "(operation_id,path_id,locator,native_sha256,projection_json,"
            "projection_sha256,echo_operation_id,echo_binding_digest,deadline_ms,"
            "authority_head,created_at_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                operation_id,
                path_id,
                locator,
                native_sha256,
                projection_raw,
                projection_sha256,
                echo_operation_id,
                echo_digest,
                deadline_ms,
                authority_head,
                self._clock(),
            ),
        )
        return candidate

    @staticmethod
    def _database_identity(database: sqlite3.Connection) -> tuple[int, int]:
        rows = database.execute("PRAGMA database_list").fetchall()
        main = next((row for row in rows if row[1] == "main"), None)
        if main is None or not main[2]:
            raise NativeEgressError("egress_catalog_mismatch")
        info = Path(main[2]).stat()
        return info.st_dev, info.st_ino

    @staticmethod
    def _path_identity(path: Path) -> tuple[int, int]:
        info = path.stat()
        return info.st_dev, info.st_ino

    @staticmethod
    def _binding_from_row(catalog_id: str, row: sqlite3.Row) -> OperationBinding:
        return OperationBinding(
            catalog_id=catalog_id,
            path_id=str(row["path_id"]),
            operation_id=str(row["operation_id"]),
            locator=str(row["locator"]),
            native_sha256=str(row["native_sha256"]),
            projection_sha256=str(row["projection_sha256"]),
            echo_operation_id=str(row["echo_operation_id"]),
            echo_binding_digest=str(row["echo_binding_digest"]),
            deadline_ms=int(row["deadline_ms"]),
            authority_head=str(row["authority_head"]),
        )

    def binding(self, catalog_id: str, operation_id: str) -> OperationBinding:
        catalog = self._catalogs.get(catalog_id)
        if catalog is None:
            raise NativeEgressError("egress_catalog_invalid")
        with self._database(catalog) as database:
            row = database.execute(
                "SELECT * FROM mandatory_egress_operations WHERE operation_id=?",
                (operation_id,),
            ).fetchone()
        if row is None:
            raise NativeEgressError("egress_operation_missing")
        return self._binding_from_row(catalog_id, row)

    def binding_for_native(
        self, native_bytes: bytes, *, allowed_paths: frozenset[str]
    ) -> OperationBinding:
        """Resolve one exact admitted native effect; ambiguity always fails closed."""

        digest = _digest(native_bytes)
        matches: list[OperationBinding] = []
        for catalog_id in sorted(self._catalogs):
            catalog = self._catalogs[catalog_id]
            with self._database(catalog) as database:
                rows = database.execute(
                    "SELECT * FROM mandatory_egress_operations "
                    "WHERE native_sha256=? ORDER BY operation_id",
                    (digest,),
                ).fetchall()
            matches.extend(
                self._binding_from_row(catalog_id, row)
                for row in rows
                if str(row["path_id"]) in allowed_paths
            )
        if len(matches) != 1:
            raise NativeEgressError("egress_operation_ambiguous")
        return matches[0]

    def release_registered(
        self,
        native_bytes: bytes,
        *,
        allowed_paths: frozenset[str],
        effect: Callable[[bytes], _Result],
    ) -> _Result:
        binding = self.binding_for_native(native_bytes, allowed_paths=allowed_paths)
        return self.release(binding, native_bytes, effect)

    def _load_projection(self, binding: OperationBinding) -> dict[str, Any]:
        catalog = self._catalogs[binding.catalog_id]
        with self._database(catalog) as database:
            row = database.execute(
                "SELECT projection_json FROM mandatory_egress_operations "
                "WHERE operation_id=?",
                (binding.operation_id,),
            ).fetchone()
        if row is None:
            raise NativeEgressError("egress_operation_missing")
        raw = bytes(row[0])
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise NativeEgressError("egress_operation_invalid") from None
        if not isinstance(value, dict) or canonical_bytes(value) != raw:
            raise NativeEgressError("egress_operation_invalid")
        return value

    def _publication_transport_matches(self, retained: Mapping[str, Any]) -> bool:
        return self._publication_transport(retained) is not None

    def _publication_transport(
        self, retained: Mapping[str, Any]
    ) -> EchoTransport | None:
        control = self._publication_control
        publication = retained.get("publication")
        if (
            control is not None
            and isinstance(publication, Mapping)
            and not control.admits(
                {
                    "surface_ref": publication.get("surface_ref"),
                    "audience": publication.get("audience"),
                }
            )
        ):
            # Paused (#629 A): no transport, so no attempt is recorded and the
            # obligation stays queued on its original route.
            return None
        return self._unpaused_publication_transport(retained)

    def _unpaused_publication_transport(
        self, retained: Mapping[str, Any]
    ) -> EchoTransport | None:
        if retained["origin"] == PRIVATE_SIBLING_POLICY_ORIGIN:
            return next(
                (
                    private.transport
                    for private in self._private_siblings.values()
                    if retained == private.policy
                ),
                None,
            )
        # Use an adapter only for the original authenticated destination.
        if retained["schema"] != self._policy["schema"]:
            return None
        if retained["schema"] == "daimon-visibility-policy/v3":
            matches = retained["publication"] == self._policy["publication"]
        else:
            matches = all(
                retained.get(field) == self._policy.get(field)
                for field in ("bot_id", "chat_id", "topic_id")
            )
        return self._transport if matches else None

    def _retained_publication_transport(
        self, journal: EchoJournal, binding: OperationBinding
    ) -> EchoTransport | None:
        return self._publication_transport(
            journal.retained_policy(
                binding.echo_operation_id, binding.echo_binding_digest
            )
        )

    def _mandatory(
        self,
        binding: OperationBinding,
        database: sqlite3.Connection,
        *,
        retained_publication: bool = False,
    ) -> MandatoryEcho:
        catalog = self._catalogs[binding.catalog_id]
        journal = EchoJournal(
            database,
            catalog_id=binding.catalog_id,
            authentication_key=self._proof_key,
        )
        return MandatoryEcho(
            journal,
            transport=(
                self._transport
                if not self._private_siblings
                else self._retained_publication_transport(journal, binding)
            ),
            transport_matches=self._publication_transport_matches,
            resolve=lambda _operation: self._load_projection(binding),
            authorize=lambda _record: (
                self._authorize_retained(binding, catalog)
                if retained_publication
                else self._authorize(binding, catalog)
            ),
            clock=self._clock,
            storage_guard=self.local_storage,
        )

    @contextmanager
    def _retry_execution_guard(self) -> Iterator[None]:
        deadline = self._attempt_deadline.get()
        acquired = False
        try:
            acquired = (
                self._echo_execution.acquire()
                if deadline is None
                else self._echo_execution.acquire(
                    timeout=self._remaining_attempt_seconds(deadline)
                )
            )
            if not acquired:
                raise NativeEgressError("egress_attempt_deadline")
            yield
        finally:
            if acquired:
                self._echo_execution.release()

    def _retry_mandatory(
        self, binding: OperationBinding, database: sqlite3.Connection
    ) -> MandatoryEcho:
        installation_digest = self._installation_digest
        owner_actor = self._owner_actor
        owner_verifier = self._verify_owner_binding
        if installation_digest is None or owner_actor is None or owner_verifier is None:
            raise NativeEgressError("egress_recovery_unavailable")
        catalog = self._catalogs[binding.catalog_id]
        journal = EchoJournal(
            database,
            catalog_id=binding.catalog_id,
            authentication_key=self._proof_key,
        )

        def verify_retry(
            raw: bytes, echo_binding: dict[str, Any], latest_attempt_id: str
        ) -> RetryDecision:
            if (
                _digest(canonical_bytes(echo_binding)) != binding.echo_binding_digest
                or echo_binding["policy"]["origin"] == PRIVATE_SIBLING_POLICY_ORIGIN
            ):
                raise NativeEgressError("egress_retry_unauthorized")
            return verify_echo_retry_command(
                raw,
                installation_sha256=installation_digest,
                policy_sha256=self.policy_digest,
                operation=binding,
                latest_attempt_id=latest_attempt_id,
                owner_actor=owner_actor,
                at_ms=self._clock(),
                verify_owner_binding=owner_verifier,
            )

        return MandatoryEcho(
            journal,
            transport=(
                self._transport
                if not self._private_siblings
                else self._retained_publication_transport(journal, binding)
            ),
            transport_matches=self._publication_transport_matches,
            resolve=lambda _operation: self._load_projection(binding),
            # Only the separately authenticated owner retry may finish an
            # old human-publication obligation. It never issues a native permit.
            authorize=lambda _record: self._authorize_retained(binding, catalog),
            clock=self._clock,
            verify_retry=verify_retry,
            execution_guard=self._retry_execution_guard,
            storage_guard=self.local_storage,
        )

    def _authorize(self, binding: OperationBinding, catalog: _Catalog) -> bool:
        with self._database(catalog) as database:
            if self._retired_status(database, binding) is not None:
                return False  # A regressed clock never reopens retired authority.
        return (
            self._authorize_retained(binding, catalog)
            and self._clock() < binding.deadline_ms
        )

    def _authorize_retained(self, binding: OperationBinding, catalog: _Catalog) -> bool:
        """Current immutable content/authority, without native send lifetime."""
        current = self.binding(binding.catalog_id, binding.operation_id)
        if current != binding:
            return False
        try:
            native = catalog.resolve(binding.locator)
            return (
                isinstance(native, bytes)
                and _digest(native) == binding.native_sha256
                and catalog.authorize(binding) is True
            )
        except Exception:
            return False

    def _retirement_authentication(self, value: dict[str, Any]) -> str:
        return hmac.new(
            self._proof_key,
            b"dm.native-publication-retirement/v1\0" + canonical_bytes(value),
            hashlib.sha256,
        ).hexdigest()

    def _retired_status(
        self, database: sqlite3.Connection, binding: OperationBinding
    ) -> dict[str, Any] | None:
        row = database.execute(
            "SELECT retirement_json FROM mandatory_egress_operations "
            "WHERE operation_id=?",
            (binding.operation_id,),
        ).fetchone()
        if row is None or row[0] is None:
            return None
        try:
            raw = row[0]
            if not isinstance(raw, str) or len(raw.encode()) > 4096:
                raise ValueError
            value = json.loads(raw)
            authentication = value.pop("authentication")
            if (
                set(value)
                != {
                    "schema",
                    "binding",
                    "status",
                    "proof_sha256",
                    "confirmed_at_ms",
                    "retired_at_ms",
                }
                or value["schema"] != "dm.native-publication-retirement/v1"
                or value["binding"] != asdict(binding)
                or canonical_bytes({**value, "authentication": authentication}).decode()
                != raw
                or not hmac.compare_digest(
                    authentication, self._retirement_authentication(value)
                )
                or type(value["confirmed_at_ms"]) is not int
                or type(value["retired_at_ms"]) is not int
                or value["retired_at_ms"]
                - max(binding.deadline_ms, value["confirmed_at_ms"])
                < PUBLICATION_RETENTION_MS
                or not isinstance(value["proof_sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", value["proof_sha256"]) is None
            ):
                raise ValueError
            status = value["status"]
            if (
                set(status)
                != {"state", "part_count", "confirmed_parts", "binding_digest"}
                or status["state"] != "confirmed"
                or type(status["part_count"]) is not int
                or not 0 < status["part_count"] <= 128
                or type(status["confirmed_parts"]) is not int
                or status["confirmed_parts"] != status["part_count"]
                or status["binding_digest"] != binding.echo_binding_digest
            ):
                raise ValueError
            return {
                **status,
                "cache_retired": True,
                "retired_at_ms": value["retired_at_ms"],
                "last_failure": None,
            }
        except Exception:
            raise NativeEgressError("egress_retirement_invalid") from None

    def _retire_publications_on(
        self, database: sqlite3.Connection, catalog_id: str, *, limit: int
    ) -> int:
        """Compact confirmed technical copies inside the existing native writer.

        The exact native operation retains an authenticated proof summary. No
        parent result, release count, original, uncertain attempt or key changes.
        """
        if not database.in_transaction:
            raise NativeEgressError("egress_transaction_required")
        now = self._clock()
        rows = database.execute(
            "SELECT n.* FROM echo_v2_obligations e JOIN mandatory_egress_operations n "
            "ON n.echo_operation_id=e.operation_id WHERE n.deadline_ms<=? "
            "AND n.retirement_json IS NULL ORDER BY n.deadline_ms,n.operation_id",
            (now - PUBLICATION_RETENTION_MS,),
        ).fetchall()
        if len(rows) > MAX_RECORDS:
            raise NativeEgressError("echo_capacity")
        journal = EchoJournal(
            database, catalog_id=catalog_id, authentication_key=self._proof_key
        )
        retired = 0
        for row in rows:
            if retired >= limit:
                break
            binding = self._binding_from_row(catalog_id, row)
            record = journal._load(
                binding.echo_operation_id, binding.echo_binding_digest
            )
            if (
                record["binding"]["policy"]["schema"] != "daimon-visibility-policy/v3"
                or record["binding"].get("publication_not_after_ms")
                != binding.deadline_ms
            ):
                continue
            status = _echo_status(record)
            if status["state"] != "confirmed":
                continue
            confirmed_at = max(
                part["attempts"][-1]["response_at_ms"] for part in record["parts"]
            )
            if now - confirmed_at < PUBLICATION_RETENTION_MS:
                continue
            value = {
                "schema": "dm.native-publication-retirement/v1",
                "binding": asdict(binding),
                "status": status,
                "proof_sha256": _digest(canonical_bytes(record)),
                "confirmed_at_ms": confirmed_at,
                "retired_at_ms": now,
            }
            value["authentication"] = self._retirement_authentication(value)
            database.execute(
                "UPDATE mandatory_egress_operations SET retirement_json=? "
                "WHERE operation_id=?",
                (canonical_bytes(value).decode(), binding.operation_id),
            )
            self._retired_status(database, binding)
            database.execute(
                "DELETE FROM echo_v2_obligations WHERE operation_id=?",
                (binding.echo_operation_id,),
            )
            retired += 1
        return retired

    def retire_confirmed_publications(
        self, *, limit: int = PUBLICATION_RETIREMENT_BATCH
    ) -> dict[str, int]:
        """Owner-local bounded maintenance; no transport or new attention."""
        if type(limit) is not int or not 1 <= limit <= PUBLICATION_RETIREMENT_BATCH:
            raise NativeEgressError("egress_worker_bounds")
        retired = 0
        for catalog_id, catalog in sorted(self._catalogs.items()):
            if retired >= limit:
                break
            with self._database(catalog) as database:
                database.execute("BEGIN IMMEDIATE")
                retired += self._retire_publications_on(
                    database, catalog_id, limit=limit - retired
                )
                database.commit()
        return {"retired": retired}

    def inspect(self, binding: OperationBinding) -> dict[str, Any]:
        catalog = self._catalogs.get(binding.catalog_id)
        if catalog is None:
            raise NativeEgressError("egress_catalog_invalid")
        with self._database(catalog) as database:
            try:
                retired = self._retired_status(database, binding)
                if retired is not None:
                    return retired
                return self._mandatory(binding, database).inspect(
                    binding.echo_operation_id, binding.echo_binding_digest
                )
            except EchoError as exception:
                raise NativeEgressError(str(exception)) from None

    def ambiguity_challenge(self, binding: OperationBinding) -> dict[str, str]:
        """Return bounded identifiers without projection, request, or secret data."""

        if self._installation_digest is None or self._owner_actor is None:
            raise NativeEgressError("egress_recovery_unavailable")
        catalog = self._catalogs.get(binding.catalog_id)
        if catalog is None:
            raise NativeEgressError("egress_catalog_invalid")
        with self._database(catalog) as database:
            try:
                echo = self._retry_mandatory(binding, database).ambiguity(
                    binding.echo_operation_id, binding.echo_binding_digest
                )
            except EchoError as exception:
                raise NativeEgressError(str(exception)) from None
        return {
            "visibility_installation_sha256": self._installation_digest,
            "policy_sha256": self.policy_digest,
            "catalog_id": binding.catalog_id,
            "path_id": binding.path_id,
            "native_operation_id": binding.operation_id,
            **echo,
        }

    def inspect_retained(self, binding: OperationBinding) -> dict[str, Any]:
        """Authenticated historical echo status, not continuing send authority.

        Only trusted composition uses this API after current disclosure checks.
        Completed releases count successful effects, not attempts: zero must
        never be used to infer that a network call did not happen.
        """
        catalog = self._catalogs.get(binding.catalog_id)
        if (
            catalog is None
            or self.binding(binding.catalog_id, binding.operation_id) != binding
        ):
            raise NativeEgressError("egress_operation_mismatch")
        with self._database(catalog) as database:
            database.execute("BEGIN")
            try:
                state = self._retired_status(database, binding)
                if state is None:
                    state = self._mandatory(binding, database).inspect_retained(
                        binding.echo_operation_id, binding.echo_binding_digest
                    )
            except EchoError as exception:
                raise NativeEgressError(str(exception)) from None
            row = database.execute(
                "SELECT release_count FROM mandatory_egress_operations "
                "WHERE operation_id=?",
                (binding.operation_id,),
            ).fetchone()
            if row is None:
                raise NativeEgressError("egress_operation_missing")
            return {
                "echo_state": state["state"],
                "confirmed_parts": state["confirmed_parts"],
                "part_count": state["part_count"],
                "completed_releases": int(row[0]),
                "expires_at_ms": binding.deadline_ms,
                "echo_last_failure": state["last_failure"],
            }

    def reconcile_publication(self, binding: OperationBinding) -> dict[str, Any]:
        """Explicit trusted recovery of an exact existing publication proof.

        No publisher send, native permit, deadline extension or release occurs.
        Current authority/content and the authenticated original journal remain
        required. Partial publication stays incomplete for carrier recovery.
        """
        catalog = self._catalogs.get(binding.catalog_id)
        if catalog is None:
            raise NativeEgressError("egress_catalog_invalid")
        with (
            self._retry_execution_guard(),
            self._publication_database(catalog) as database,
        ):
            try:
                with self.local_storage():
                    retired = self._retired_status(database, binding)
                    if retired is not None:
                        return retired
                    echo = self._mandatory(binding, database, retained_publication=True)
                return echo.reconcile_publication(
                    binding.echo_operation_id, binding.echo_binding_digest
                )
            except EchoError as exception:
                raise NativeEgressError(str(exception)) from None

    def prepare_publication_completion(self, binding: OperationBinding) -> None:
        """Check current owner backend before freezing the one recovery window."""
        catalog = self._catalogs.get(binding.catalog_id)
        if catalog is None or not self._authorize_retained(binding, catalog):
            raise NativeEgressError("egress_authority_blocked")
        try:
            with self._database(catalog) as database:
                journal = EchoJournal(
                    database,
                    catalog_id=binding.catalog_id,
                    authentication_key=self._proof_key,
                )
                transport = self._retained_publication_transport(journal, binding)
            prepare = getattr(transport, "prepare_publication_completion", None)
            if prepare is None:
                raise NativeEgressError("echo_publication_completion_unavailable")
            prepare()
        except EchoError as exception:
            raise NativeEgressError(str(exception)) from None

    def complete_publication(
        self, binding: OperationBinding, control: dict[str, Any]
    ) -> dict[str, Any]:
        """Finish only missing parts under the frozen explicit recovery window."""
        catalog = self._catalogs.get(binding.catalog_id)
        if catalog is None:
            raise NativeEgressError("egress_catalog_invalid")
        with (
            self._retry_execution_guard(),
            self._publication_database(catalog) as database,
        ):
            try:
                with self.local_storage():
                    echo = self._mandatory(binding, database, retained_publication=True)
                return echo.complete_publication(
                    binding.echo_operation_id, binding.echo_binding_digest, control
                )
            except EchoError as exception:
                raise NativeEgressError(str(exception)) from None

    def retry_ambiguous(
        self, binding: OperationBinding, authorization: bytes
    ) -> dict[str, Any]:
        """Owner-only recovery serialized with ordinary publication execution."""

        catalog = self._catalogs.get(binding.catalog_id)
        if catalog is None:
            raise NativeEgressError("egress_catalog_invalid")
        try:
            with (
                self._retry_execution_guard(),
                self._publication_database(catalog) as database,
            ):
                with self.local_storage():
                    echo = self._retry_mandatory(binding, database)
                return echo.retry_ambiguous(
                    binding.echo_operation_id,
                    binding.echo_binding_digest,
                    authorization,
                )
        except NativeEgressError:
            raise
        except EchoError as exception:
            if str(exception).startswith("echo_retry"):
                raise NativeEgressError("egress_retry_unauthorized") from None
            raise NativeEgressError(str(exception)) from None

    def advance_one(self, binding: OperationBinding) -> dict[str, Any]:
        catalog = self._catalogs.get(binding.catalog_id)
        if catalog is None:
            raise NativeEgressError("egress_catalog_invalid")
        with (
            self._retry_execution_guard(),
            self._publication_database(catalog) as database,
        ):
            try:
                with self.local_storage():
                    retired = self._retired_status(database, binding)
                    if retired is not None:
                        return retired
                    echo = self._mandatory(binding, database)
                return echo.advance(
                    binding.echo_operation_id, binding.echo_binding_digest
                )
            except EchoError as exception:
                raise NativeEgressError(str(exception)) from None

    def prepare_visibility(self, binding: OperationBinding) -> dict[str, Any]:
        """Prepare all retained parts before a check-only transport attempt.

        Preserve the existing finite preparation behavior, including an exact
        stop on ambiguous publication. This is the selected echo prerequisite,
        separate from the bounded native-network attempt and its socket fence.
        """
        state = self.inspect(binding)
        for _ in range(state["part_count"] + 1):
            if state.get("state") in {"confirmed", "suppressed", "ambiguous"}:
                break
            previous = state
            state = self.advance_one(binding)
            if (
                state["state"] == "queued"
                and state["confirmed_parts"] == previous["confirmed_parts"]
            ):
                break  # No progress; preserve the existing retry/backoff policy.
        return state

    def _issue_permit_locked(
        self,
        binding: OperationBinding,
        native_bytes: bytes,
        *,
        advance_visibility: bool = True,
    ) -> ReleasePermit:
        catalog = self._catalogs.get(binding.catalog_id)
        if catalog is None or binding.path_id not in PEER_EGRESS_PATHS:
            raise NativeEgressError("egress_operation_invalid")
        if _digest(native_bytes) != binding.native_sha256:
            raise NativeEgressError("egress_operation_mismatch")
        if not self._authorize(binding, catalog):
            raise NativeEgressError("egress_authority_blocked")
        if binding.path_id in INTRA_BEING_LANE_PATHS and not (
            self._mirror_sibling_conversations
            and binding.path_id in SIBLING_CONVERSATION_PATHS
        ):
            nonce = str(uuid.uuid4())
            self._live_permits.add(nonce)
            return ReleasePermit(binding, nonce, self._permit_marker)
        with self._database(catalog) as database:
            try:
                echo = self._mandatory(binding, database)
                state = echo.inspect(
                    binding.echo_operation_id, binding.echo_binding_digest
                )
                for _ in range(state["part_count"] + 1 if advance_visibility else 0):
                    if state.get("state") in {
                        "confirmed",
                        "ambiguous",
                        "suppressed",
                    }:
                        break
                    state = echo.advance(
                        binding.echo_operation_id, binding.echo_binding_digest
                    )
                echo.require_discharged(
                    binding.echo_operation_id, binding.echo_binding_digest
                )
                # A late publication observation durably closes the old native
                # window, even if the wall clock later moves backwards. This
                # denial is never evidence that a prior native write did not occur.
                if echo.observed_at_or_after(
                    binding.echo_operation_id,
                    binding.echo_binding_digest,
                    binding.deadline_ms,
                ):
                    raise NativeEgressError("egress_authority_blocked")
            except EchoError as exception:
                if str(exception) in {"echo_not_confirmed", "echo_not_discharged"}:
                    raise NativeEgressError("egress_echo_not_confirmed") from None
                raise NativeEgressError(str(exception)) from None
        nonce = str(uuid.uuid4())
        self._live_permits.add(nonce)
        return ReleasePermit(binding, nonce, self._permit_marker)

    def _prepare_release_visibility(
        self, binding: OperationBinding, native_bytes: bytes
    ) -> None:
        if (
            binding.catalog_id not in self._catalogs
            or binding.path_id not in PEER_EGRESS_PATHS
        ):
            raise NativeEgressError("egress_operation_invalid")
        if _digest(native_bytes) != binding.native_sha256:
            raise NativeEgressError("egress_operation_mismatch")
        if not self._authorize(binding, self._catalogs[binding.catalog_id]):
            raise NativeEgressError("egress_authority_blocked")
        if binding.path_id in INTRA_BEING_LANE_PATHS and not (
            self._mirror_sibling_conversations
            and binding.path_id in SIBLING_CONVERSATION_PATHS
        ):
            return
        self.prepare_visibility(binding)

    def _consume_permit_locked(
        self,
        permit: ReleasePermit,
        native_bytes: bytes,
        effect: Callable[[bytes], _Result],
    ) -> _Result:
        if (
            not isinstance(permit, ReleasePermit)
            or permit._marker is not self._permit_marker
            or permit.nonce not in self._live_permits
        ):
            raise NativeEgressError("egress_permit_invalid")
        self._live_permits.remove(permit.nonce)
        if _digest(native_bytes) != permit.binding.native_sha256:
            raise NativeEgressError("egress_operation_mismatch")
        result = effect(native_bytes)
        catalog = self._catalogs[permit.binding.catalog_id]
        with self._database(catalog) as database:
            database.execute("BEGIN IMMEDIATE")
            database.execute(
                "UPDATE mandatory_egress_operations SET release_count=release_count+1 "
                "WHERE operation_id=?",
                (permit.binding.operation_id,),
            )
            database.commit()
        return result

    def release(
        self,
        binding: OperationBinding,
        native_bytes: bytes,
        effect: Callable[[bytes], _Result],
    ) -> _Result:
        """Issue and consume exactly one permit without releasing the shared fence."""

        self._prepare_release_visibility(binding, native_bytes)
        with self._fence:
            permit = self._issue_permit_locked(
                binding, native_bytes, advance_visibility=False
            )
            return self._consume_permit_locked(permit, native_bytes, effect)

    @staticmethod
    def _remaining_attempt_seconds(deadline_ns: int) -> float:
        remaining = (deadline_ns - time.monotonic_ns()) / 1_000_000_000
        if remaining <= 0:
            raise NativeEgressError("egress_attempt_deadline")
        return remaining

    def release_bounded(
        self,
        binding: OperationBinding,
        native_bytes: bytes,
        effect: Callable[[bytes], _Result],
        *,
        deadline_ns: int,
    ) -> _Result:
        """Check already-discharged visibility at the actual bounded writer.

        Connect/setup and visibility preparation belong to the caller. This
        path never advances Telegram, returns a reusable permit, or abandons
        a writer. The effect must enforce this same deadline on socket I/O.
        Fence waits use the remaining budget; controller SQLite busy waits fail
        immediately. Owner callbacks, other stores and filesystem completion
        retain runtime ownership and their qualified local-storage assumptions.
        """
        if (
            not isinstance(deadline_ns, int)
            or isinstance(deadline_ns, bool)
            or deadline_ns <= 0
        ):
            raise NativeEgressError("egress_attempt_deadline")
        inherited = self._attempt_deadline.get()
        if inherited is not None:
            deadline_ns = min(deadline_ns, inherited)
        token = self._attempt_deadline.set(deadline_ns)
        acquired = False
        try:
            acquired = self._fence.acquire(
                timeout=self._remaining_attempt_seconds(deadline_ns)
            )
            if not acquired:
                raise NativeEgressError("egress_attempt_deadline")
            self._remaining_attempt_seconds(deadline_ns)
            permit = self._issue_permit_locked(
                binding, native_bytes, advance_visibility=False
            )

            def write(checked: bytes) -> _Result:
                # Validation may consume time. Never begin I/O after that time
                # expires, even if the wall-clock carrier is still active.
                self._remaining_attempt_seconds(deadline_ns)
                if self._clock() >= binding.deadline_ms:
                    raise NativeEgressError("egress_authority_blocked")
                return effect(checked)

            return self._consume_permit_locked(permit, native_bytes, write)
        finally:
            if acquired:
                self._fence.release()
            self._attempt_deadline.reset(token)

    def release_registered_bounded(
        self,
        native_bytes: bytes,
        *,
        allowed_paths: frozenset[str],
        effect: Callable[[bytes], _Result],
        deadline_ns: int,
    ) -> _Result:
        if not isinstance(deadline_ns, int) or isinstance(deadline_ns, bool):
            raise NativeEgressError("egress_attempt_deadline")
        inherited = self._attempt_deadline.get()
        if inherited is not None:
            deadline_ns = min(inherited, deadline_ns)
        self._remaining_attempt_seconds(deadline_ns)
        token = self._attempt_deadline.set(deadline_ns)
        try:
            binding = self.binding_for_native(native_bytes, allowed_paths=allowed_paths)
            return self.release_bounded(
                binding, native_bytes, effect, deadline_ns=deadline_ns
            )
        finally:
            self._attempt_deadline.reset(token)

    def release_all(
        self,
        bindings: tuple[OperationBinding, ...],
        native_bytes: bytes,
        effect: Callable[[bytes], _Result],
    ) -> _Result:
        if not bindings:
            raise NativeEgressError("egress_permit_invalid")
        for binding in bindings:
            self._prepare_release_visibility(binding, native_bytes)
        with self._fence:
            permits = [
                self._issue_permit_locked(item, native_bytes, advance_visibility=False)
                for item in bindings
            ]
            # Every dependency is consumed by this one carrier call.  Consume the
            # first around I/O and invalidate the remaining permits immediately.
            first, *rest = permits
            for permit in rest:
                self._live_permits.remove(permit.nonce)
            return self._consume_permit_locked(first, native_bytes, effect)

    def _queued_bindings(
        self, *, unexpired_at_ms: int | None = None
    ) -> list[tuple[int, str, str, OperationBinding]]:
        rows: list[tuple[int, str, str, OperationBinding]] = []
        for catalog_id, catalog in self._catalogs.items():
            with self._database(catalog) as database:
                query = (
                    "SELECT * FROM mandatory_egress_operations "
                    "WHERE retirement_json IS NULL"
                )
                parameters: tuple[int, ...] = ()
                if unexpired_at_ms is not None:
                    query += " AND deadline_ms > ?"
                    parameters = (unexpired_at_ms,)
                query += " ORDER BY created_at_ms, operation_id"
                for row in database.execute(query, parameters):
                    binding = self._binding_from_row(catalog_id, row)
                    rows.append(
                        (
                            int(row["created_at_ms"]),
                            binding.operation_id,
                            catalog_id,
                            binding,
                        )
                    )
        rows.sort(key=lambda item: item[:3])
        return rows

    def run_worker_batch(
        self, *, limit: int = 32, include_status: bool = True
    ) -> dict[str, int | str | None]:
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= 128
            or type(include_status) is not bool
        ):
            raise NativeEgressError("egress_worker_bounds")
        processed = 0
        # Scheduling only: an expired native binding cannot authorize advance.
        # Explicit status/history still inspect every retained obligation.
        for _, _, _, binding in self._queued_bindings(unexpired_at_ms=self._clock()):
            if processed >= limit:
                break
            try:
                state = self.inspect(binding)["state"]
            except NativeEgressError:
                continue
            if state != "queued":
                continue
            self.advance_one(binding)
            processed += 1
        return {"processed": processed, **(self.status() if include_status else {})}

    def status(self) -> dict[str, int | str | None]:
        counts = {"pending": 0, "retryable": 0, "quarantined": 0}
        oldest: int | None = None
        now = self._clock()
        for created, _, _, binding in self._queued_bindings():
            try:
                state = self.inspect(binding)["state"]
            except NativeEgressError:
                counts["quarantined"] += 1
                continue
            if state == "queued":
                counts["pending"] += 1
                age = max(0, now - created)
                oldest = age if oldest is None else max(oldest, age)
            elif state == "ambiguous":
                counts["quarantined"] += 1
        with self._worker_lock:
            worker_state = self._worker_state
            worker_failures = self._worker_failures
        registry_healthy = (
            self._registry_closed
            and self._validated_paths is not None
            and set(self._paths) == set(self._validated_paths)
            and all(
                catalog_id in self._catalogs
                for catalog_ids in self._paths.values()
                for catalog_id in catalog_ids
            )
            and all(self._paths.values())
        )
        return {
            **counts,
            "oldest_pending_age_ms": oldest,
            "worker_state": worker_state,
            "worker_failures": worker_failures,
            "registry_state": "closed" if self._registry_closed else "open",
            "registry_healthy": registry_healthy,
            "registered_catalogs": len(self._catalogs),
            "registered_paths": len(self._paths),
            "registered_bindings": sum(len(value) for value in self._paths.values()),
        }

    # -- #629: publication control ----------------------------------------
    def attach_publication_control(self, control: Any) -> None:
        """Bind the composing body's durable pause (the latest binding wins)."""
        self._publication_control = control

    def publication_routes(self) -> list[dict[str, Any]]:
        """Every effective publication route of this controller (#629 C).

        The default route and each owner-signed private sibling pair are
        listed independently: a loaded pair has its own transport even when
        the default transport is absent and `release_enabled` is false.
        """

        def route(
            kind: str,
            policy: Mapping[str, Any],
            transport: Any,
            embodiments: list[str] | None,
        ) -> dict[str, Any]:
            publication = policy.get("publication")
            path = getattr(transport, "path", None)
            return {
                "route": kind,
                "embodiments": embodiments,
                "socket_path": None if path is None else str(path),
                "publication": (
                    None
                    if not isinstance(publication, Mapping)
                    else {
                        "surface_ref": publication.get("surface_ref"),
                        "audience": publication.get("audience"),
                    }
                ),
                "policy_sha256": _digest(canonical_bytes(dict(policy))),
            }

        routes = []
        if self._transport is not None:
            routes.append(route("default", self._policy, self._transport, None))
        for pair, private in sorted(
            self._private_siblings.items(), key=lambda item: sorted(item[0])
        ):
            routes.append(
                route(
                    "private-sibling", private.policy, private.transport, sorted(pair)
                )
            )
        return routes

    def loaded_route_binding(self) -> dict[str, Any]:
        return {
            "installation_sha256": self._installation_digest,
            "application_reference": self._application_reference,
            "policy_origin": self._policy.get("origin"),
            "release_enabled": self.release_enabled,
            "private_sibling_routes": len(self._private_siblings),
        }

    def _publication_records(
        self, resource: Mapping[str, Any]
    ) -> list[tuple[int, OperationBinding, dict[str, Any]]]:
        from .publication_control import _same_resource

        found = []
        for created, _, _, binding in self._queued_bindings():
            catalog = self._catalogs[binding.catalog_id]
            try:
                with self._database(catalog) as database:
                    if self._retired_status(database, binding) is not None:
                        continue
                    journal = EchoJournal(
                        database,
                        catalog_id=binding.catalog_id,
                        authentication_key=self._proof_key,
                    )
                    record = journal._load(
                        binding.echo_operation_id, binding.echo_binding_digest
                    )
            except (EchoError, NativeEgressError, sqlite3.Error):
                continue
            if _same_resource(record["binding"]["policy"].get("publication"), resource):
                found.append((created, binding, record))
        return found

    def publication_obligations(
        self, resource: Mapping[str, Any], *, since_ms: int | None
    ) -> list[dict[str, Any]]:
        """Unsettled native obligations of one resource with part evidence."""
        from .publication_control import (
            MAX_READBACK,
            NEVER_ATTEMPTED,
            PRODUCER_NATIVE,
            PROVEN,
            UNCERTAIN,
        )

        items: list[dict[str, Any]] = []
        for created, binding, record in self._publication_records(resource):
            state = _echo_status(record)["state"]
            if state in {"confirmed", "suppressed"}:
                continue
            parts = []
            for index, part in enumerate(record["parts"]):
                result = _record_part_result(record, index)[0]
                parts.append(
                    {
                        "index": index,
                        "evidence": (
                            PROVEN
                            if result == "confirmed"
                            else UNCERTAIN
                            if part["attempts"]
                            else NEVER_ATTEMPTED
                        ),
                    }
                )
            policy = record["binding"]["policy"]
            route = self._unpaused_publication_transport(policy)
            if state != "queued":
                pending, reason = "unresolved", state
            elif route is None:
                # Retained from a producer whose route is no longer loaded: it
                # is never redirected; closed visibility cannot settle it.
                pending, reason = "unresolved", "original_route_unavailable"
            else:
                pending, reason = "pending", None
            items.append(
                {
                    "producer": PRODUCER_NATIVE,
                    "id": binding.echo_operation_id,
                    "binding_sha256": binding.echo_binding_digest,
                    "state": pending,
                    "reason": reason,
                    "original_destination": {
                        "policy_origin": policy.get("origin"),
                        "policy_sha256": _digest(canonical_bytes(policy)),
                        "socket_path": (
                            None
                            if getattr(route, "path", None) is None
                            else str(getattr(route, "path", None))
                        ),
                    },
                    "not_after_ms": record["binding"].get("publication_not_after_ms"),
                    "created_ms": created,
                    "arrived": since_ms is not None and created >= since_ms,
                    "parts": parts,
                }
            )
            if len(items) >= MAX_READBACK:
                break
        return items

    def publication_group(
        self, resource: Mapping[str, Any], group: Mapping[str, Any]
    ) -> OperationBinding | None:
        if not isinstance(group, Mapping) or set(group) != {
            "operation_id",
            "binding_sha256",
        }:
            return None
        for _created, binding, _record in self._publication_records(resource):
            if (
                binding.echo_operation_id == group["operation_id"]
                and binding.echo_binding_digest == group["binding_sha256"]
            ):
                return binding
        return None

    def reconcile_publication_group(
        self,
        resource: Mapping[str, Any],
        group: Mapping[str, Any],
        *,
        completion: Callable[[int], dict[str, Any]],
    ) -> dict[str, Any]:
        """Reconcile one native group on its original journal (#629 B).

        Uses the existing exact-proof inspection and bounded completion of
        never-attempted parts. Requires the caller's reconcile grant; the
        original route must still be loaded, otherwise uncertainty is kept.
        """
        from .publication_control import PublicationControlError

        binding = self.publication_group(resource, group)
        if binding is None:
            raise PublicationControlError("publication_group_unknown")
        catalog = self._catalogs[binding.catalog_id]

        def load() -> dict[str, Any]:
            with self._database(catalog) as database:
                journal = EchoJournal(
                    database,
                    catalog_id=binding.catalog_id,
                    authentication_key=self._proof_key,
                )
                return journal._load(
                    binding.echo_operation_id, binding.echo_binding_digest
                )

        original = load()
        policy = original["binding"]["policy"]
        not_after = original["binding"].get("publication_not_after_ms")
        reason = None
        if self._unpaused_publication_transport(policy) is None:
            reason = "original_route_unavailable"
        else:
            # Authenticated historical status: the original deadline may have
            # passed, which ends ordinary send authority but not recovery.
            try:
                state = self.inspect_retained(binding)["echo_state"]
                if state == "ambiguous":
                    state = self.reconcile_publication(binding)["state"]
            except NativeEgressError as error:
                state, reason = "unavailable", str(error)
            if reason is not None:
                pass
            elif state == "ambiguous":
                reason = "uncertain_parts"
            elif state == "queued":
                now = self._clock()
                current = load()
                if not any(
                    _record_part_result(current, index)[0] == "confirmed"
                    for index in range(len(current["parts"]))
                ):
                    # No pinned anchor: completion cannot apply and a fresh
                    # commit would be a new publication. Left unsent.
                    reason = "anchor_never_attempted"
                elif not isinstance(not_after, int) or now < not_after:
                    # Before the original deadline only the ordinary (paused)
                    # sender may submit; completion opens after it.
                    reason = "completion_not_open"
                else:
                    try:
                        self.prepare_publication_completion(binding)
                        state = self.complete_publication(binding, completion(now))[
                            "state"
                        ]
                    except NativeEgressError as error:
                        reason = str(error)
                    if reason is None and state != "confirmed":
                        reason = "uncertain_parts"
        record = load()
        from .publication_control import NEVER_ATTEMPTED, PROVEN, UNCERTAIN

        return {
            "id": binding.echo_operation_id,
            "settled": _echo_status(record)["state"] == "confirmed",
            "reason": reason,
            "parts": [
                {
                    "index": index,
                    "evidence": (
                        PROVEN
                        if _record_part_result(record, index)[0] == "confirmed"
                        else UNCERTAIN
                        if part["attempts"]
                        else NEVER_ATTEMPTED
                    ),
                }
                for index, part in enumerate(record["parts"])
            ],
        }

    def operation_record(self, binding: OperationBinding) -> dict[str, Any]:
        """Bounded diagnostic record; intentionally excludes payload/projection text."""

        return {
            **asdict(binding),
            "native_sha256": binding.native_sha256,
            "projection_sha256": binding.projection_sha256,
        }
