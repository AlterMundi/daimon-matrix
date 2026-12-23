"""List which project repositories lack NORTE.md or say it must be completed."""

import argparse
import json
import os
import subprocess
from collections.abc import Sequence
from pathlib import Path

MAP_NAME = "NORTE.md"
PLACEHOLDER_STATUS = "STATUS: TO BE COMPLETED"
STATES = ("missing", "to_be_completed", "present")


def _git(repository: Path, *args: str) -> bytes:
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    env.update(
        GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0"
    )
    result = subprocess.run(
        ["git", "-C", str(repository), *args],
        env=env,
        capture_output=True,
        timeout=10,
        check=False,
    )
    if result.returncode:
        raise ValueError(f"Cannot read the selected revision of {repository}.")
    return result.stdout


def map_state(text: str) -> str:
    """Say whether the text has the status line; its content is not judged."""
    lines = (line.strip() for line in text.splitlines())
    return "to_be_completed" if PLACEHOLDER_STATUS in lines else "present"


def norte_state(repository: Path, ref: str = "HEAD") -> str:
    """Return the state of the root map at one commit, reading nothing else."""
    if _git(repository, "rev-parse", "--show-prefix").strip():
        raise ValueError(f"Select the exact project Git root, not {repository}.")
    commit = _git(
        repository, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"
    )
    entry = _git(repository, "ls-tree", commit.decode().strip(), "--", MAP_NAME).split()
    # A directory or a symbolic link of that name is not a map.
    if not entry or entry[0] not in (b"100644", b"100755"):
        return "missing"
    blob = _git(repository, "cat-file", "blob", entry[2].decode())
    return map_state(blob.decode("utf-8-sig", errors="replace"))


def check_repositories(
    repositories: Sequence[Path], ref: str = "HEAD"
) -> dict[str, list[str]]:
    """Group the repositories by the state of their map, in the given order."""
    found: dict[str, list[str]] = {state: [] for state in STATES}
    for repository in repositories:
        found[norte_state(repository, ref)].append(str(repository))
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repositories", type=Path, nargs="+")
    parser.add_argument(
        "--ref", default="HEAD", help="revision to read, such as origin/HEAD"
    )
    args = parser.parse_args()
    try:
        found = check_repositories(args.repositories, args.ref)
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"{error}\n")
    print(json.dumps(found))
    if any(found[state] for state in STATES if state != "present"):
        parser.exit(1)


if __name__ == "__main__":
    main()
