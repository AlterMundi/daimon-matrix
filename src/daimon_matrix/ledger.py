"""Matrix ledger composition with the existing Weave and projection policies."""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from daimon_core.ledger import BUSY_TIMEOUT_MS as BUSY_TIMEOUT_MS
from daimon_core.ledger import (
    CONVERSATION_EVIDENCE_MAX_BYTES as CONVERSATION_EVIDENCE_MAX_BYTES,
)
from daimon_core.ledger import (
    CONVERSATION_EVIDENCE_MAX_EVENTS as CONVERSATION_EVIDENCE_MAX_EVENTS,
)
from daimon_core.ledger import (
    SCHEMA_VERSION as SCHEMA_VERSION,
)
from daimon_core.ledger import STATE_DOMAIN as STATE_DOMAIN
from daimon_core.ledger import (
    Clock as Clock,
)
from daimon_core.ledger import (
    Ledger as CoreLedger,
)
from daimon_core.ledger import (
    LedgerAuthoringExpired as LedgerAuthoringExpired,
)
from daimon_core.ledger import (
    LedgerEquivocationError as LedgerEquivocationError,
)
from daimon_core.ledger import (
    LedgerError as LedgerError,
)
from daimon_core.ledger import (
    LedgerGapError as LedgerGapError,
)
from daimon_core.ledger import (
    LedgerStateError as LedgerStateError,
)
from daimon_core.ledger import (
    LedgerStorageBusy as LedgerStorageBusy,
)
from daimon_core.ledger import (
    Preview as Preview,
)
from daimon_core.ledger import UUIDFactory as UUIDFactory
from daimon_core.ledger import (
    _assert_owner_directory as _assert_owner_directory,
)
from daimon_core.ledger import (
    _assert_owner_file as _assert_owner_file,
)
from daimon_core.ledger import (
    _now_ms,
)

from .weave import EventAuthority, EventSigner, create_event, verify_event


class Ledger(CoreLedger[EventAuthority, EventSigner]):
    """Keep the original Matrix constructor and validation behavior."""

    def __init__(
        self,
        path: str | Path,
        *,
        authority: EventAuthority,
        local_origin: Mapping[str, str],
        clock: Clock = _now_ms,
        uuid_factory: UUIDFactory = uuid.uuid4,
    ) -> None:
        super().__init__(
            path,
            authority=authority,
            local_origin=local_origin,
            clock=clock,
            uuid_factory=uuid_factory,
            create_event=create_event,
            verify_event=verify_event,
        )

    def _busy_timeout_ms(self) -> int:
        return BUSY_TIMEOUT_MS

    def _conversation_evidence_limits(self) -> tuple[int, int]:
        return CONVERSATION_EVIDENCE_MAX_EVENTS, CONVERSATION_EVIDENCE_MAX_BYTES

    def _check_local_append(
        self,
        database: sqlite3.Connection,
        *,
        kind: str,
        subject: str,
        payload: Mapping[str, Any],
    ) -> None:
        # A card may have been signed before its separate
        # relationship-store commit. Preserve its exact retry.
        if (
            kind == "matrix/relationship-card"
            and database.execute(
                "SELECT 1 FROM events WHERE kind=? AND subject=? "
                "AND json_extract(event_json, '$.payload.sequence') "
                ">= ? LIMIT 1",
                (kind, subject, payload["sequence"]),
            ).fetchone()
            is not None
        ):
            raise LedgerStateError("relationship_card_revision_conflict")

    def diff(
        self, *, kind: str | None = None, subject: str | None = None
    ) -> list[dict[str, Any]]:
        from .projections import ProjectionEngine

        entries = ProjectionEngine(self).snapshot()["entries"]
        return [
            entry
            for entry in entries
            if (kind is None or entry["kind"] == kind)
            and (subject is None or entry["subject"] == subject)
        ]


__all__ = [
    "BUSY_TIMEOUT_MS",
    "SCHEMA_VERSION",
    "Ledger",
    "LedgerEquivocationError",
    "LedgerError",
    "LedgerGapError",
    "LedgerStateError",
    "Preview",
]
