"""List the project repositories whose NORTE.md is missing, unwritten or broken."""

import argparse
import json
import os
import re
import subprocess
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import NamedTuple

MAP_NAME = "NORTE.md"
RULES_NAME = "AGENTS.md"
PLACEHOLDER_STATUS = "STATUS: TO BE COMPLETED"
# The bounds stated in docs/project-contract.md.
FILE_BYTES = 512 * 1024
DIRECTORY_FILES = 200
LINKS = 40

_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:|//")
_REFERENCE = re.compile(r"^ {0,3}\[[^\]^][^\]]*\]:[ \t]*(\S+)", re.MULTILINE)
_FORGE_FILE = re.compile(
    r"https?://(?P<repository>[^/]+/[^/]+/[^/]+)(?:/-)?/blob/(?P<ref>[^/]+)/(?P<path>.+)"
)


class Link(NamedTuple):
    """One inline Markdown link, split at its anchor."""

    path: str
    section: str


class Entry(NamedTuple):
    """What Git has at one path."""

    mode: str
    oid: str
    size: int
    path: str


class Findings:
    """What keeps one repository from passing."""

    def __init__(self) -> None:
        self.missing = False
        self.to_be_completed = False
        self.failed: list[str] = []
        self.not_checked: list[str] = []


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


class Revision:
    """One commit of a repository, read from Git objects only."""

    def __init__(self, repository: Path, ref: str) -> None:
        if _git(repository, "rev-parse", "--show-prefix").strip():
            raise ValueError(f"Select the exact project Git root, not {repository}.")
        self.repository = repository
        self.commit = (
            _git(
                repository,
                "rev-parse",
                "--verify",
                "--end-of-options",
                f"{ref}^{{commit}}",
            )
            .decode()
            .strip()
        )

    def entries(self, path: str, *options: str) -> list[Entry]:
        rows = _git(
            self.repository,
            "ls-tree",
            "-z",
            "-l",
            "--full-tree",
            *options,
            self.commit,
            "--",
            path,
        ).split(b"\0")
        found = []
        for row in filter(None, rows):
            meta, name = row.split(b"\t", 1)
            mode, _, oid, size = meta.decode().split()
            found.append(
                Entry(mode, oid, int(size) if size != "-" else 0, os.fsdecode(name))
            )
        return found

    def entry(self, path: str) -> Entry | None:
        return next((e for e in self.entries(path) if e.path == path), None)

    def text(self, entry: Entry) -> str:
        """Return a file's text, or raise LookupError saying why it is not read."""
        if entry.mode == "120000":
            raise LookupError("is a symbolic link, which is not followed")
        if entry.mode not in ("100644", "100755"):
            raise LookupError("is not a regular file")
        if entry.size > FILE_BYTES:
            raise LookupError(f"has more than {FILE_BYTES} bytes")
        body = _git(self.repository, "cat-file", "blob", entry.oid)
        try:
            text = body.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = "\0"
        if "\0" in text:
            raise LookupError("is not UTF-8 text")
        return text


def _links(text: str) -> Iterator[Link]:
    for rest in text.split("](")[1:]:
        target = re.split(r"[) \n]", rest, maxsplit=1)[0].strip("<>")
        path, _, section = target.partition("#")
        if path:
            yield Link(path.replace("%20", " "), section)


def _joined(document: str, path: str) -> str | None:
    """Resolve a relative path from a document; None when it leaves the repository."""
    if path.startswith("/") or any(ord(character) < 32 for character in path):
        return None
    parts = document.split("/")[:-1]
    for part in path.split("/"):
        if part == "..":
            if not parts:
                return None
            parts.pop()
        elif part.lower() == ".git":
            return None
        elif part not in ("", "."):
            parts.append(part)
    return "/".join(parts) or None


def _section(text: str, anchor: str) -> str | None:
    """Return the only section with this anchor, up to the next of its level."""
    lines = text.splitlines()
    headings = []
    fenced = False
    for number, line in enumerate(lines):
        if line.lstrip().startswith("```"):
            fenced = not fenced
        heading = re.match(r"(#{1,6}) (.*)", line)
        if heading and not fenced:
            title = heading[2].strip().lower().replace(" ", "-")
            slug = "".join(c for c in title if c.isalnum() or c in "-_")
            headings.append((number, len(heading[1]), slug))
    found = [(number, level) for number, level, slug in headings if slug == anchor]
    if len(found) != 1:
        return None
    start, level = found[0]
    end = next((n for n, depth, _ in headings if n > start and depth <= level), None)
    return "\n".join(lines[start:end])


def _check_target(
    revision: Revision, document: str, link: Link, failed: list[str]
) -> str | None:
    """Check one relative target; return the governing section it names."""
    path = _joined(document, link.path)
    if path is None:
        failed.append(f"{document} names {link.path}, which is outside the repository")
        return None
    entry = revision.entry(path)
    if entry is None:
        failed.append(f"{document} names {path}, which is not at this commit")
        return None
    if entry.mode == "040000":
        files = [e for e in revision.entries(f"{path}/", "-r") if e.mode[:3] == "100"]
        if not files or len(files) > DIRECTORY_FILES:
            failed.append(
                f"{document} names the directory {path}, which has {len(files)} files"
                f" and not 1 to {DIRECTORY_FILES}"
            )
        return None
    try:
        text = revision.text(entry)
    except LookupError as why:
        failed.append(f"{document} names {path}, which {why}")
        return None
    if not link.section:
        return None
    section = _section(text, link.section)
    if section is None:
        failed.append(
            f"{document} names {path}#{link.section}, which is not exactly one section"
        )
    return section


def _relative(text: str, document: str, failed: list[str]) -> list[Link]:
    """The links that belong to the guide, once each."""
    for target in _REFERENCE.findall(text):
        if not _SCHEME.match(target) and not target.startswith("#"):
            failed.append(
                f"{document} names {target} in a reference-style link;"
                " write it as [text](path)"
            )
    links = []
    for link in dict.fromkeys(_links(text)):
        if _SCHEME.match(link.path):
            continue
        if ":" in link.path:
            failed.append(f"{document} names {link.path}, a path with a colon")
            continue
        links.append(link)
    if len(links) > LINKS:
        failed.append(f"{document} has more than {LINKS} relative links")
    return links[:LINKS]


def _repository_name(url: str) -> str:
    """Return host/owner/name for a clone URL, in lower case."""
    url = re.sub(r"^[a-z+]+://", "", url.strip().lower())
    url = re.sub(r"^[^/@]*@", "", url)
    url = re.sub(r"^([^/:]+):(?:\d+/)?", r"\1/", url)
    return url.rstrip("/").removesuffix(".git")


def _owner_names(repositories: Sequence[Path]) -> dict[str, Path]:
    names: dict[str, Path] = {}
    for repository in repositories:
        try:
            url = _git(repository, "config", "--local", "--get", "remote.origin.url")
        except ValueError:
            continue
        names.setdefault(_repository_name(url.decode()), repository)
    return names


def check_repository(
    repository: Path,
    ref: str = "HEAD",
    owners: dict[str, Path] | None = None,
    visited: tuple[str, ...] = (),
) -> Findings:
    """Check the map, and everything it makes part of the guide, at one commit."""
    revision = Revision(repository, ref)
    found = Findings()
    rules = revision.entry(RULES_NAME)
    if rules is not None:
        try:
            revision.text(rules)
        except LookupError as why:
            found.failed.append(f"{RULES_NAME} {why}")
    entry = revision.entry(MAP_NAME)
    if entry is None:
        found.missing = True
        return found
    try:
        text = revision.text(entry)
    except LookupError as why:
        found.failed.append(f"{MAP_NAME} {why}")
        return found

    lines = [line.strip() for line in text.splitlines()]
    first = next((line for line in lines if line and not line.startswith("#")), "")
    found.to_be_completed = not first or first.startswith(PLACEHOLDER_STATUS)

    relative = _relative(text, MAP_NAME, found.failed)
    for link in relative:
        section = _check_target(revision, MAP_NAME, link, found.failed)
        if section is None:
            continue
        document = _joined(MAP_NAME, link.path) or link.path
        for inner in _relative(section, document, found.failed):
            _check_target(revision, document, inner._replace(section=""), found.failed)

    external = [
        link for link in dict.fromkeys(_links(text)) if _SCHEME.match(link.path)
    ]
    external += [
        Link(*target.partition("#")[::2])
        for target in _REFERENCE.findall(text)
        if _SCHEME.match(target)
    ]
    pointers = [
        (link, match) for link in external if (match := _FORGE_FILE.match(link.path))
    ]
    own_map = relative or any(line.startswith("## ") for line in lines)
    if external and not pointers and not own_map:
        found.failed.append(
            f"{MAP_NAME} points outside this repository without naming the owning"
            " repository and the path of a file"
        )
    for link, match in pointers:
        _check_pointer(link, match, ref, owners or {}, visited, found)
    return found


def _check_pointer(
    link: Link,
    match: re.Match[str],
    ref: str,
    owners: dict[str, Path],
    visited: tuple[str, ...],
    found: Findings,
) -> None:
    """Follow a pointer only into a local clone of the repository that owns it."""
    name = _repository_name(match["repository"])
    named = f"{match['repository']} {match['path']}"
    if name not in owners:
        found.not_checked.append(named)
        return
    if name in visited:
        found.failed.append(f"{MAP_NAME} points to {named}, which points back")
        return
    # A link pinned to a commit is checked there; a branch, at the selected revision.
    if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", match["ref"]):
        ref = match["ref"]
    if match["path"] == MAP_NAME and not link.section:
        owner = check_repository(owners[name], ref, owners, (*visited, name))
        if owner.missing:
            found.failed.append(f"{MAP_NAME} points to {named}, which is missing")
        found.to_be_completed |= owner.to_be_completed
        found.failed += [f"{match['repository']}: {why}" for why in owner.failed]
        found.not_checked += owner.not_checked
        return
    failed: list[str] = []
    _check_target(
        Revision(owners[name], ref), MAP_NAME, Link(match["path"], link.section), failed
    )
    found.failed += [f"{match['repository']}: {why}" for why in failed]


def check_repositories(
    repositories: Sequence[Path], ref: str = "HEAD", clones: Sequence[Path] = ()
) -> dict[str, object]:
    """Group the repositories that do not pass, in the given order."""
    owners = _owner_names([*repositories, *clones])
    missing: list[str] = []
    to_be_completed: list[str] = []
    failed: dict[str, list[str]] = {}
    not_checked: dict[str, list[str]] = {}
    for repository in repositories:
        name = str(repository)
        found = check_repository(repository, ref, owners)
        if found.missing:
            missing.append(name)
        if found.to_be_completed:
            to_be_completed.append(name)
        if found.failed:
            failed[name] = found.failed
        if found.not_checked:
            not_checked[name] = found.not_checked
    return {
        "missing": missing,
        "to_be_completed": to_be_completed,
        "failed": failed,
        "not_checked_here": not_checked,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repositories", type=Path, nargs="+")
    parser.add_argument(
        "--ref", default="HEAD", help="revision to read, such as origin/HEAD"
    )
    parser.add_argument(
        "--clone",
        type=Path,
        action="append",
        default=[],
        help="local clone of a repository that a map points to",
    )
    args = parser.parse_args()
    try:
        report = check_repositories(args.repositories, args.ref, args.clone)
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"{error}\n")
    print(json.dumps(report, sort_keys=True))
    if any(report.values()):
        parser.exit(1)


if __name__ == "__main__":
    main()
