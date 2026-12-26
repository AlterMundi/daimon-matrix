"""Which DaimonMemoryKit release this body has installed, for its signed status."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Final

RELEASE_SCHEMA: Final = "dmk.release/v1"
CURRENT: Final = ".local/share/daimon-memory-kit/runtime/current/RELEASE.json"
MAX_BYTES: Final = 1024 * 1024
_TAG: Final = re.compile(r"v[0-9]{1,6}(?:\.[0-9]{1,6}){2}(?:-[0-9A-Za-z.-]{1,32})?")
_COMMIT: Final = re.compile(r"[0-9a-f]{40}")


def installed_dmk_release(home: Path | None = None) -> dict[str, str] | None:
    """Tag and commit of the kit's ``current`` installation, or None if unknown.

    It says what is installed, not what a conversation opened earlier still runs.
    """
    try:
        path = (Path.home() if home is None else home) / CURRENT
        if not path.is_file():
            return None
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return None
        manifest = json.loads(raw)
    except (OSError, RuntimeError, ValueError, RecursionError):
        return None
    if not isinstance(manifest, dict) or manifest.get("schema") != RELEASE_SCHEMA:
        return None
    tag, commit = manifest.get("tag"), manifest.get("commit")
    if (
        not isinstance(tag, str)
        or not isinstance(commit, str)
        or _TAG.fullmatch(tag) is None
        or _COMMIT.fullmatch(commit) is None
    ):
        return None
    return {"tag": tag, "commit": commit}
