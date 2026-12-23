"""List which project repositories have a written NORTE.md, and which do not."""

import argparse
import json
import os
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path

MAP_NAME = "NORTE.md"
PLACEHOLDER_STATUS = "STATUS: TO BE COMPLETED"
STATES = ("missing", "to_be_completed", "pointer", "written")
OWN_WORDS = 3

_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)
# A fence opens anywhere in a line, also in a quotation or a list.
_CODE = re.compile(
    r"^[^`~\n]*(```|~~~).*?(?:^[^`~\n]*\1[^\n]*$|\Z)", re.DOTALL | re.MULTILINE
)
_UNDERLINED = re.compile(r"^(.*\S.*)\n {0,3}(?:=+|-+) *$", re.MULTILINE)
_HEADING = re.compile(r" {0,3}(#{1,6})(?:\s|$)")
# Any bracket, tag, entity, address or path counts as a link: when in doubt, the
# text is not its own.
_LINK = re.compile(r"[\[<`|]|&#?\w+;|[/\\]\w|\w[.:@]+\w")
# Own text is a line that is a plain sentence from end to end, with or without a
# list marker. Whatever else Markdown can hold is left out without naming it.
_SENTENCE = re.compile(
    r"^(?!.* {5}) {0,3}(?:(?:[-*+]|\d+[.)]) +)?(?=\S)"
    r"((?:[^\W_]|[ *_,.;:!?¡¿()'\"«»\u2013-\u201d\u2026-])+)$",
    re.MULTILINE,
)
_WORD = re.compile(r"[^\W\d_]+")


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


def _has_own_text(text: str) -> bool:
    """Whether a section after the title has words and no link, also below it."""
    lines = text.split("\n")
    headings = [
        (number, len(match[1]))
        for number, line in enumerate(lines)
        if (match := _HEADING.match(line))
    ]
    for index, (start, level) in enumerate(headings[1:], start=1):
        later = headings[index + 1 :]
        end = later[0][0] if later else len(lines)
        whole = next((number for number, depth in later if depth <= level), len(lines))
        sentences = _SENTENCE.findall("\n".join(lines[start + 1 : end]))
        words = _WORD.findall(" ".join(sentences))
        if len(words) >= OWN_WORDS and not _LINK.search("\n".join(lines[start:whole])):
            return True
    return False


def map_state(text: str) -> str:
    """Judge a map by its own text alone; a link is never followed."""
    if PLACEHOLDER_STATUS in text:
        return "to_be_completed"
    text = _COMMENT.sub("", "\n".join(text.splitlines()))
    # A code block is not own text: it is left as a mark that counts as a link.
    text = _UNDERLINED.sub(r"## \1", _CODE.sub("[", text))
    if _has_own_text(text):
        return "written"
    return "pointer" if _LINK.search(text) else "to_be_completed"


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
    if any(found[state] for state in STATES if state != "written"):
        parser.exit(1)


if __name__ == "__main__":
    main()
