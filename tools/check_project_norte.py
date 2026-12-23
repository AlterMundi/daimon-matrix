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
    r"https?://(?P<repository>[^/]+/[^/]+/[^/]+)(?:/-)?/(?:blob|tree)/(?P<rest>[^/]+/.+)"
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

    def __init__(self, repository: Path, ref: str, label: str = "") -> None:
        if _git(repository, "rev-parse", "--show-prefix").strip():
            raise ValueError(f"Select the exact project Git root, not {repository}.")
        self.repository = repository
        self.label = label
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


def _relative(text: str, document: str, failed: list[str]) -> list[Link]:
    """The relative links of a document, once each."""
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


def _named_revision(
    repository: Path, rest: str, label: str
) -> tuple[Revision, str] | None:
    """Split REF/PATH at a ref the clone has: a full commit, a branch or a tag."""
    parts = rest.split("/")
    for size in range(1, len(parts)):
        name, path = "/".join(parts[:size]), "/".join(parts[size:])
        refs = [
            f"refs/remotes/origin/{name}",
            f"refs/heads/{name}",
            f"refs/tags/{name}",
        ]
        if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", name):
            refs = [name]
        for ref in refs:
            try:
                if ref != name:
                    _git(repository, "show-ref", "--verify", "--quiet", ref)
                return Revision(repository, ref, label), path
            except ValueError:
                continue
    return None


def _says_nothing(text: str) -> bool:
    return all(not line or line.startswith("#") for line in _lines(text))


def _is_placeholder(text: str) -> bool:
    first = (line for line in _lines(text) if line and not line.startswith("#"))
    return next(first, "").startswith(PLACEHOLDER_STATUS)


def _states_direction(text: str) -> bool:
    """Whether a section of the map has a line of its own, and not only links."""
    section = False
    for line in _lines(text):
        if line.startswith("#"):
            section = section or line.startswith("## ")
        elif section and line and "](" not in line:
            return True
    return False


def _lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines()]


def _owner_names(repositories: Sequence[Path]) -> dict[str, Path]:
    names: dict[str, Path] = {}
    for repository in repositories:
        try:
            url = _git(repository, "config", "--local", "--get", "remote.origin.url")
        except ValueError:
            continue
        names.setdefault(_repository_name(url.decode()), repository)
    return names


class _Guide:
    """Follow every kind of pointer the same way: resolve, read, judge."""

    def __init__(self, owners: dict[str, Path]) -> None:
        self.owners = owners
        self.found = Findings()

    def resolve(
        self, revision: Revision, document: str, link: Link
    ) -> tuple[Revision, str] | None:
        """Return the commit and path a link names, or record why it has none."""
        forge = _FORGE_FILE.match(link.path)
        if forge is None:
            path = _joined(document, link.path)
            if path is not None:
                return revision, path
        else:
            repository, rest = forge["repository"], forge["rest"]
            owner = self.owners.get(_repository_name(repository))
            if owner is None:
                self.found.not_checked.append(f"{repository} {rest}")
                return None
            named = _named_revision(owner, rest, f"{repository}: ")
            if named is None:
                self.found.not_checked.append(
                    f"{repository} {rest}: unverified, its ref is not in the clone"
                )
                return None
            revision, path = named[0], _joined("", named[1])
            if path is not None:
                return revision, path
        self.found.failed.append(
            f"{revision.label}{document} names {link.path},"
            " which is outside the repository"
        )
        return None

    def read(self, revision: Revision, path: str, named_by: str) -> dict[str, str]:
        """Return the text of a file, or of every file of a directory."""
        entry = revision.entry(path)
        if entry is None:
            self.found.failed.append(
                f"{named_by} names {path}, which is not at this commit"
            )
            return {}
        entries = [entry]
        if entry.mode == "040000" and path not in (MAP_NAME, RULES_NAME):
            entries = revision.entries(f"{path}/", "-r")
            if len(entries) > DIRECTORY_FILES:
                self.found.failed.append(
                    f"{named_by} names the directory {path}, which has"
                    f" {len(entries)} files and not at most {DIRECTORY_FILES}"
                )
                return {}
        texts = {}
        for one in entries:
            try:
                texts[one.path] = revision.text(one)
            except LookupError as why:
                self.found.failed.append(f"{named_by} names {one.path}, which {why}")
        return texts

    def judge(
        self,
        revision: Revision,
        path: str,
        section: str,
        named_by: str,
        active: tuple[tuple[str, str], ...] = (),
    ) -> None:
        """Judge what a pointer names: its status, its section and its own links."""
        texts = self.read(revision, path, named_by)
        if not texts:
            return
        if any(map(_is_placeholder, texts.values())) or all(
            map(_says_nothing, texts.values())
        ):
            self.found.to_be_completed = True
        document = revision.label + path
        if section:
            block = _section(texts[path], section) if path in texts else None
            if block is None:
                self.found.failed.append(
                    f"{named_by} names {path}#{section},"
                    " which is not exactly one section"
                )
            else:
                for link in _relative(block, document, self.found.failed):
                    target = self.resolve(revision, path, link)
                    if target is not None:
                        # The anchor of an inner link selects nothing: the link
                        # names the whole file, and is not followed further.
                        self.judge(*target, "", document, (*active, _key(target)))
        if path == MAP_NAME and (revision.commit, path) not in active:
            self.follow_map(revision, texts[path], (*active, (revision.commit, path)))

    def follow_map(
        self, revision: Revision, text: str, active: tuple[tuple[str, str], ...]
    ) -> None:
        """Judge everything a map names, in its own repository or in another."""
        document = revision.label + MAP_NAME
        relative = _relative(text, document, self.found.failed)
        external = [
            link for link in dict.fromkeys(_links(text)) if _SCHEME.match(link.path)
        ]
        external += [
            Link(*target.partition("#")[::2])
            for target in _REFERENCE.findall(text)
            if _SCHEME.match(target)
        ]
        pointers = relative + [
            link for link in external if _FORGE_FILE.match(link.path)
        ]
        only_back = bool(pointers)
        for link in pointers:
            target = self.resolve(revision, MAP_NAME, link)
            if target is None:
                only_back = False
                continue
            only_back = only_back and _key(target) in active
            self.judge(*target, link.section, document, active)
        if _states_direction(text):
            return
        if only_back:
            self.found.failed.append(f"{document} only points back to itself")
        elif external and not pointers:
            self.found.failed.append(
                f"{document} points outside this repository without naming the owning"
                " repository and the path of a file"
            )


def _key(target: tuple[Revision, str]) -> tuple[str, str]:
    """Identify a place by its commit and path."""
    return target[0].commit, target[1]


def check_repository(
    repository: Path, ref: str = "HEAD", owners: dict[str, Path] | None = None
) -> Findings:
    """Check the map, and everything it makes part of the guide, at one commit."""
    revision = Revision(repository, ref)
    guide = _Guide(owners or {})
    if revision.entry(RULES_NAME) is not None:
        guide.read(revision, RULES_NAME, "The guide")
    if revision.entry(MAP_NAME) is None:
        guide.found.missing = True
    else:
        guide.judge(revision, MAP_NAME, "", "The guide")
    return guide.found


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
            failed[name] = list(dict.fromkeys(found.failed))
        if found.not_checked:
            not_checked[name] = list(dict.fromkeys(found.not_checked))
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
        "--ref",
        default="HEAD",
        help="revision to read of each listed repository, such as origin/HEAD",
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
