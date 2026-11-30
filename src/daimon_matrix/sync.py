"""Compatibility imports for the transport-neutral sync implementation."""

from daimon_core.sync import (
    DELTA_DOMAIN as DELTA_DOMAIN,
)
from daimon_core.sync import (
    DELTA_SCHEMA,
    HEADS_SCHEMA,
    MAX_SYNC_DOCUMENT_BYTES,
    RECEIPT_SCHEMA,
    REQUEST_SCHEMA,
    SyncProtocolError,
    peer_id,
    validate_heads,
    validate_heads_document,
    validate_receipt,
)
from daimon_core.sync import (
    RECEIPT_DOMAIN as RECEIPT_DOMAIN,
)
from daimon_core.sync import (
    REQUEST_DOMAIN as REQUEST_DOMAIN,
)
from daimon_core.sync import (
    Document as Document,
)
from daimon_core.sync import (
    Origin as Origin,
)
from daimon_core.sync import (
    SyncEngine as CoreSyncEngine,
)

from .weave import EventAuthority, EventSigner


class SyncEngine(CoreSyncEngine[EventAuthority, EventSigner]):
    """Sync with the existing Matrix event authority."""


__all__ = [
    "DELTA_SCHEMA",
    "HEADS_SCHEMA",
    "MAX_SYNC_DOCUMENT_BYTES",
    "RECEIPT_SCHEMA",
    "REQUEST_SCHEMA",
    "SyncEngine",
    "SyncProtocolError",
    "peer_id",
    "validate_heads",
    "validate_heads_document",
    "validate_receipt",
]
