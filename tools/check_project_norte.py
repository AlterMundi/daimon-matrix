"""List project repositories with no NORTE.md and those still to be completed."""

import argparse
import json
import os
import subprocess
from collections.abc import Sequence
from pathlib import Path

MAP_NAME = "NORTE.md"
PLACEHOLDER_STATUS = "STATUS: TO BE COMPLETED"


def _git(repository: Path, *args: str) -> str:
    env = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    env["GIT_OPTIONAL_LOCKS"] = "0"
    result = subprocess.run(
        ["git", "-C", str(repository), *args],
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        check=False,
    )
    if result.returncode:
        raise ValueError(f"Cannot read the selected revision of {repository}.")
    return result.stdout


def norte_state(repository: Path, ref: str = "HEAD") -> str:
    """Return missing, to_be_completed or present for the committed root map."""
    if _git(repository, "rev-parse", "--show-prefix").strip():
        raise ValueError(f"Select the exact project Git root, not {repository}.")
    commit = _git(
        repository, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"
    ).strip()
    if MAP_NAME not in _git(repository, "ls-tree", "-z", "--name-only", commit).split(
        "\0"
    ):
        return "missing"
    lines = (
        line.strip()
        for line in _git(repository, "show", f"{commit}:{MAP_NAME}").splitlines()
    )
    first = next((line for line in lines if line and not line.startswith("#")), "")
    if not first or first.startswith(PLACEHOLDER_STATUS):
        return "to_be_completed"
    return "present"


def check_repositories(
    repositories: Sequence[Path], ref: str = "HEAD"
) -> dict[str, list[str]]:
    """Group the repositories that still need a map, in the given order."""
    pending: dict[str, list[str]] = {"missing": [], "to_be_completed": []}
    for repository in repositories:
        state = norte_state(repository, ref)
        if state in pending:
            pending[state].append(str(repository))
    return pending


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repositories", type=Path, nargs="+")
    parser.add_argument(
        "--ref", default="HEAD", help="revision to read, such as origin/HEAD"
    )
    args = parser.parse_args()
    try:
        pending = check_repositories(args.repositories, args.ref)
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"{error}\n")
    print(json.dumps(pending, sort_keys=True))
    if any(pending.values()):
        parser.exit(1)


if __name__ == "__main__":
    main()
