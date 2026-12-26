"""Every commit of DMK that a workflow checks out is one of its releases."""

import re
import subprocess
import sys
from pathlib import Path

REPO = "AlterMundi/daimon-memory-kit"
pins: dict[str, str] = {}
for path in Path(".github/workflows").glob("*.yml"):
    for ref in re.findall(rf"repository: {REPO}\n\s+ref: (\S+)", path.read_text()):
        pins.setdefault(ref, path.name)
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
