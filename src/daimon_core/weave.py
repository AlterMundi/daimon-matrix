"""Shared Weave page encoding, limits and protocol errors."""

from collections.abc import Mapping, Sequence
from typing import Any, Final

from .canonical import CanonicalError, canonical_bytes

Event = dict[str, Any]
MAX_PAGE_BYTES: Final = 1024 * 1024
MAX_PAGE_EVENTS: Final = 256


class WeaveProtocolError(ValueError):
    """Stable fail-closed protocol error."""


def canonical_event_bytes(value: Any) -> bytes:
    try:
        return canonical_bytes(value)
    except CanonicalError as exception:
        raise WeaveProtocolError("invalid_canonical_value") from exception


def page_bytes(events: Sequence[Mapping[str, Any]]) -> bytes:
    return canonical_event_bytes({"events": list(events)})
