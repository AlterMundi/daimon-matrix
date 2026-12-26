"""The commit of DMK that this repository names is one, and is a release."""

import re
import subprocess
import sys
from pathlib import Path

REPO = "AlterMundi/daimon-memory-kit"
pins: dict[str, str] = {}
for path in Path(".github/workflows").glob("*.yml"):
    for ref in re.findall(rf"repository: {REPO}\n\s+ref: (\S+)", path.read_text()):
        pins.setdefault(ref, path.name)
for name in ("src/daimon_matrix/memory_projection.py", "tools/qualify.py"):
    text = Path(name).read_text()
    if not (
        found := re.search(r'"?DMK_[A-Z_]+"?: (?:Final = )?"([0-9a-f]{40})"', text)
    ):
        sys.exit(f"{name} has no commit of DMK")
    pins.setdefault(found[1], name)
if len(pins) != 1:
    sys.exit(f"more than one commit of DMK: {pins}")
if not pins:
    sys.exit(f"no workflow pins {REPO}")
tags = {
    line.split()[0]
    for line in subprocess.run(
        ["git", "ls-remote", "--tags", f"https://github.com/{REPO}"],
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    ).stdout.splitlines()
}
if wrong := {r: name for r, name in pins.items() if r not in tags}:
    sys.exit(f"not a release of DMK: {wrong}. Move the pin to the tag")
print(f"{len(pins)} pinned, all released")
