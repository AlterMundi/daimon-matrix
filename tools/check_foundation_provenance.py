"""Check that the foundation text matches its own provenance record.

The repository text is the reference version of the Daimon Matrix foundation,
versioned with docs/foundation/PROVENANCE.json. This check is offline: it edits
nothing and fetches nothing. It fails only when the text and its provenance record
disagree, because that means the pin itself is wrong. The HackMD page that
carried version 1 is a historical origin, not an authority, and is not compared.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Final

PROVENANCE: Final = Path("docs/foundation/PROVENANCE.json")


def strip_front_matter(raw: bytes) -> bytes:
    """Drop one leading HackMD YAML front-matter block, exactly as pinned."""
    if not raw.startswith(b"---\n"):
        return raw
    parts = raw.split(b"---\n", 2)
    if len(parts) != 3:
        return raw
    return parts[2].lstrip(b"\n")


def fail(message: str, *details: str) -> int:
    print(f"::error::{message}")
    for line in details:
        print(f"  {line}")
    return 1


def main() -> int:
    if not PROVENANCE.is_file():
        return fail("missing foundation provenance record", str(PROVENANCE))
    try:
        provenance = json.loads(PROVENANCE.read_text())
    except json.JSONDecodeError as exc:
        return fail("unreadable foundation provenance record", str(exc))
    text_path = Path(str(provenance.get("snapshot", "")))
    expected_body = str(provenance.get("body_sha256", ""))
    expected_whole = str(provenance.get("snapshot_sha256_with_front_matter", ""))
    if not text_path.is_file() or len(expected_body) != 64:
        return fail("incomplete foundation provenance record")
    raw = text_path.read_bytes()
    body = hashlib.sha256(strip_front_matter(raw)).hexdigest()
    whole = hashlib.sha256(raw).hexdigest()
    if body != expected_body or whole != expected_whole:
        return fail(
            "foundation text does not match its own provenance record",
            f"text body sha256: {body}",
            f"provenance body sha256: {expected_body}",
            f"text sha256 with front matter: {whole}",
            f"provenance sha256 with front matter: {expected_whole}",
        )
    print(f"foundation version {provenance.get('version')} body sha256: {body}")
    print("match: foundation text equals its provenance record")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
