#!/usr/bin/env python3
"""Distributed work record: a project's issues as append-only events in Git.

Implements work standard clause 3 (see specs/work-record.md). Every item has a
forge-independent UUID; every change is one immutable event file named by the
hash of its canonical content. Clones exchange events with ordinary Git; two
edits of one field that do not see each other stay an explicit conflict until a
later edit that saw both settles it. STATE.md is generated from the record only.

    work_record.py init --prefix eg --name example-goals [--plan F] [--progress F]
    work_record.py new "Title" [--origin ID]... [--owner O] [--state open]
    states: open, in-progress, blocked (open); done, withdrawn, closed (closed)
    work_record.py comment ITEM "text"        work_record.py set ITEM FIELD VALUE
    work_record.py link-commit ITEM REPO SHA  work_record.py tombstone ITEM EVENT
    work_record.py list [--all] [--json]      work_record.py show ITEM
    work_record.py ref ITEM        exit 0 open, 3 closed, 4 conflict, 2 unknown, 5 no/invalid record, 64 usage
    work_record.py check [--base REV]         work_record.py state [--write|--check]
    work_record.py install-hook               (post-merge check in this repository)
    work_record.py new "Title" --commit       record an agreement and commit it in one call
    work_record.py refs [REV...|--pre-push]   commits cite agreed items: Record: <alias> trailers
    work_record.py install-hook --pre-push REPO   run refs before every push of REPO

The record is found from --root, $WORK_RECORD or the nearest record/project.json
above the current directory. Standard library only.
"""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import hashlib
import heapq
import json
import os
import re
import shlex
import subprocess
import sys
import unicodedata
import uuid
from pathlib import Path

EVENT_SCHEMA = "work-record/event/v1"
PROJECT_SCHEMA = "work-record/project/v1"
KINDS = ("create", "set", "comment", "link_commit", "tombstone")
CLOSED = ("done", "withdrawn", "closed")
# Protocol tokens, never display text; surfaces localize their own labels.
STATES = ("open", "in-progress", "blocked") + CLOSED
CONFLICT = "conflict"  # reserved: derived when concurrent writers disagree, never written
FIELD = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
PREFIX = re.compile(r"^[a-z][a-z0-9]{0,11}$")
EVENT_ID = re.compile(r"^[0-9a-f]{32}$")
MAX_EVENT = 64 * 1024
EXIT_CLOSED, EXIT_CONFLICT, EXIT_UNKNOWN, EXIT_NO_RECORD, EXIT_USAGE = 3, 4, 2, 5, 64


class Parser(argparse.ArgumentParser):
    """Usage errors exit 64, distinct from an unknown item (2)."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")
BT = "\u0060"


class RecordError(Exception):
    pass


class NoRecord(RecordError):
    pass


class UsageError(RecordError):
    pass


def state_token(value: str) -> str:
    token = value.strip().lower()
    if token == CONFLICT:
        raise UsageError("state 'conflict' is reserved; it is derived from disagreeing writers")
    if token not in STATES:
        raise UsageError(f"unknown state {value!r}; use one of: {', '.join(STATES)}")
    return token


def strict_json(raw):
    def refuse(token):
        raise ValueError(f"non-standard JSON constant {token}")
    return json.loads(raw, parse_constant=refuse)


def nfc(value):
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        return [nfc(v) for v in value]
    if isinstance(value, dict):
        return {nfc(k): nfc(v) for k, v in value.items()}
    return value


def canonical(event: dict) -> bytes:
    """Sorted keys, compact separators, UTF-8, NFC strings, sorted unique parents and origins."""
    body = nfc({k: v for k, v in event.items() if k != "id"})
    body["parents"] = sorted(set(body.get("parents", [])))
    body["origins"] = sorted(set(body.get("origins", [])))
    try:
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (UnicodeEncodeError, ValueError) as exc:
        raise RecordError(f"text is not valid UTF-8 JSON: {exc}") from None


def event_id(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:32]


def alias(prefix: str, item: str) -> str:
    return f"{prefix}-{item.replace('-', '')[:8]}"


def event_problem(raw: bytes, name: str, item_dir: str) -> str | None:
    """Why the bytes of file name in item directory item_dir are not a valid event, or None."""
    if not name.endswith(".json") or not EVENT_ID.match(name[:-5]):
        return "not an event file"
    try:
        event = strict_json(raw)
        ok = canonical(event) == raw and event_id(raw) == name[:-5]
    except (ValueError, TypeError, AttributeError, RecordError):
        ok = False
    if not ok or len(raw) > MAX_EVENT:
        return "content does not match its id"
    try:
        item = str(uuid.UUID(item_dir))
    except ValueError:
        return "not in an item directory"
    return Record._invalid(event, item)


class Record:
    def __init__(self, root: Path):
        self.root = root
        try:
            self.project = strict_json((root / "project.json").read_bytes())
            assert self.project.get("schema") == PROJECT_SCHEMA
            assert PREFIX.match(self.project["prefix"]) and isinstance(self.project["name"], str)
            str(uuid.UUID(self.project["project"]))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, AssertionError):
            raise NoRecord(f"{root / 'project.json'} is missing or invalid") from None
        self.prefix = self.project["prefix"]
        self.items: dict[str, dict[str, dict]] = {}
        self.errors: list[str] = []
        self.item_errors: dict[str, list[str]] = {}
        self._load()

    def _error(self, message: str, item: str | None = None):
        self.errors.append(message)
        if item:
            self.item_errors.setdefault(item, []).append(message)

    @property
    def project_dir(self) -> Path:
        return self.root.parent

    def _load(self):
        items = self.root / "items"
        if not items.is_dir():
            return
        for item_dir in sorted(items.iterdir()):
            if item_dir.name.startswith("."):
                continue
            try:
                item = str(uuid.UUID(item_dir.name))
            except ValueError:
                self._error(f"{item_dir.name}: not an item UUID")
                continue
            if not item_dir.is_dir():
                self._error(f"{item_dir.name}: not an item directory", item)
                continue
            if item != item_dir.name:
                self._error(f"{item_dir.name}: item directory is not a canonical UUID", item)
            events = {}
            for path in sorted(item_dir.iterdir()):
                name = path.name
                if name.startswith("."):
                    continue  # an interrupted write's temporary file
                if not path.is_file():
                    self._error(f"{item_dir.name}/{name}: not an event file", item)
                    continue
                try:
                    raw = path.read_bytes()
                except OSError as exc:
                    self._error(f"{item_dir.name}/{name}: unreadable ({exc.strerror})", item)
                    continue
                problem = event_problem(raw, name, item)
                if problem:
                    self._error(f"{item_dir.name}/{name}: {problem}", item)
                    continue
                events[name[:-5]] = strict_json(raw)
            creates = [i for i, e in events.items() if e["kind"] == "create"]
            if len(creates) != 1:
                self._error(f"{alias(self.prefix, item)}: {len(creates)} create events (exactly one required)", item)
            for eid, event in events.items():
                for parent in event["parents"]:
                    if parent not in events:
                        self._error(f"{alias(self.prefix, item)}/{eid}: missing parent {parent}", item)
            self.items[item] = events

    @staticmethod
    def _invalid(event, item):
        if event.get("schema") != EVENT_SCHEMA:
            return "unsupported schema"
        if event.get("item") != item:
            return "event belongs to another item"
        kind = event.get("kind")
        if kind not in KINDS:
            return "unknown kind"
        if not isinstance(event.get("actor"), str) or not event["actor"]:
            return "missing actor"
        if not isinstance(event.get("parents"), list) or not all(isinstance(p, str) and EVENT_ID.match(p) for p in event["parents"]):
            return "invalid parents"
        if not isinstance(event.get("origins"), list) or not all(isinstance(o, str) for o in event["origins"]):
            return "invalid origins"
        if kind == "create":
            fields = event.get("fields")
            if event["parents"] or not isinstance(fields, dict) or not isinstance(fields.get("title"), str) \
                    or not all(FIELD.match(k) for k in fields):
                return "create needs no parents and fields with a title"
        elif not event["parents"]:
            return "only create has no parents"
        if kind == "set" and not (isinstance(event.get("field"), str) and FIELD.match(event["field"])):
            return "set needs a field"
        if kind == "comment" and not isinstance(event.get("text"), str):
            return "comment needs text"
        if kind == "link_commit" and not (isinstance(event.get("repository"), str)
                                          and re.fullmatch(r"[0-9a-f]{7,64}", str(event.get("commit")))):
            return "link_commit needs repository and commit"
        if kind == "set" and event["field"] == "state" and event.get("value") not in STATES:
            return "state must be one of " + ", ".join(STATES)
        if kind == "create" and "state" in event["fields"] and event["fields"]["state"] not in STATES:
            return "state must be one of " + ", ".join(STATES)
        if kind == "tombstone" and not EVENT_ID.match(str(event.get("target"))):
            return "tombstone needs a target event"
        return None

    def resolve(self, ref: str) -> str:
        ref = ref.strip().lower()
        try:
            full = str(uuid.UUID(ref))
        except ValueError:
            full = None
        if full:
            if full in self.items:
                return full
            raise RecordError(f"Unknown work item {ref}")
        hexpart = ref.split("-", 1)[1] if ref.startswith(self.prefix + "-") else ref
        if not re.fullmatch(r"[0-9a-f]{8,32}", hexpart):
            raise RecordError(f"Not a work item reference: {ref} (use {self.prefix}-<8 hex> or the UUID)")
        found = [i for i in self.items if i.replace("-", "").startswith(hexpart)]
        if len(found) != 1:
            raise RecordError(f"{'Unknown' if not found else 'Ambiguous'} work item {ref}")
        return found[0]

    def ancestors(self, item: str) -> dict[str, set[str]]:
        events = self.items[item]
        out: dict[str, set[str]] = {}
        for eid in events:
            seen: set[str] = set()
            stack = [p for p in events[eid]["parents"] if p in events]
            while stack:
                p = stack.pop()
                if p not in seen:
                    seen.add(p)
                    stack.extend(q for q in events[p]["parents"] if q in events)
            out[eid] = seen
        return out

    def order(self, item: str) -> list[str]:
        """Topological order; ties broken by event id, never by timestamps."""
        events = self.items[item]
        children: dict[str, list[str]] = {e: [] for e in events}
        pending = {}
        for eid, event in events.items():
            parents = [p for p in event["parents"] if p in events]
            pending[eid] = len(parents)
            for p in parents:
                children[p].append(eid)
        ready = [e for e, n in pending.items() if n == 0]
        heapq.heapify(ready)
        out = []
        while ready:
            eid = heapq.heappop(ready)
            out.append(eid)
            for child in children[eid]:
                pending[child] -= 1
                if pending[child] == 0:
                    heapq.heappush(ready, child)
        return out

    def heads(self, item: str) -> list[str]:
        events = self.items.get(item, {})
        parents = {p for e in events.values() for p in e["parents"]}
        return sorted(e for e in events if e not in parents)

    def view(self, item: str) -> dict:
        events = self.items[item]
        anc = self.ancestors(item)
        writers: dict[str, list[str]] = {}
        for eid, event in events.items():
            if event["kind"] == "create":
                for field in event["fields"]:
                    writers.setdefault(field, []).append(eid)
            elif event["kind"] == "set":
                writers.setdefault(event["field"], []).append(eid)
        fields, conflicts = {}, {}
        for field, ids in sorted(writers.items()):
            maximal = [e for e in ids if not any(e in anc[o] for o in ids if o != e)]
            values: dict[str, list[str]] = {}
            for e in sorted(maximal):
                value = events[e]["fields"][field] if events[e]["kind"] == "create" else events[e].get("value")
                values.setdefault(json.dumps(value, sort_keys=True, ensure_ascii=False), []).append(e)
            if len(values) == 1:
                fields[field] = json.loads(next(iter(values)))
            else:
                conflicts[field] = [{"value": json.loads(v), "events": es} for v, es in sorted(values.items())]
                fields[field] = None
        hidden = {e["target"] for e in events.values() if e["kind"] == "tombstone"}
        comments, links, origins = [], [], set()
        for eid in self.order(item):
            event = events[eid]
            origins.update(event.get("origins", []))
            if event["kind"] == "comment":
                comments.append({"event": eid, "actor": event["actor"], "at": event.get("at"),
                                 "text": "[withdrawn]" if eid in hidden else event["text"]})
            elif event["kind"] == "link_commit" and eid not in hidden:
                links.append({"repository": event["repository"], "commit": event["commit"]})
        state = fields.get("state") or "open"
        return {"item": item, "alias": alias(self.prefix, item), "title": fields.get("title"),
                "state": CONFLICT if "state" in conflicts else state,
                "open": "state" not in conflicts and state not in CLOSED,
                "fields": fields, "conflicts": conflicts, "origins": sorted(origins),
                "comments": comments, "links": links, "heads": self.heads(item)}

    def append(self, item: str, kind: str, actor: str, **payload) -> str:
        event = {"schema": EVENT_SCHEMA, "item": item, "kind": kind, "actor": actor,
                 "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "parents": [] if kind == "create" else self.heads(item),
                 "origins": payload.pop("origins", [])}
        event.update(payload)
        raw = canonical(event)
        problem = self._invalid(strict_json(raw), item)
        if problem:
            raise RecordError(problem)
        if len(raw) > MAX_EVENT:
            raise RecordError("event too large")
        eid = event_id(raw)
        directory = self.root / "items" / item
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{eid}.json"
        if not path.exists():
            _write_atomic(path, raw)
        self.items.setdefault(item, {})[eid] = strict_json(raw)
        return eid

    def state_path(self) -> Path:
        return self.project_dir / self.project.get("state", "STATE.md")

    def render_state(self) -> str:
        """A pure function of the record tree and the named plan/progress files."""
        p = self.project
        lines = [f"# {p['name']}: state", "",
                 "<!-- Generated by tools/work_record.py state from record/. Do not edit; regenerate. -->", "",
                 f"Project {BT}{p['project']}{BT}, item prefix {BT}{self.prefix}{BT}.", ""]
        sources = [(kind, rel) for kind in ("plan", "progress") for rel in p.get(kind, [])]
        if sources:
            lines += ["## Sources", ""]
            for kind, rel in sources:
                path = self.project_dir / rel
                # line endings normalized, so clones with different autocrlf settings agree
                data = path.read_bytes().replace(b"\r\n", b"\n") if path.is_file() else None
                digest = hashlib.sha256(data).hexdigest()[:16] if data is not None else "missing"
                lines.append(f"- {kind}: {BT}{rel}{BT} (sha256 {digest})")
            lines.append("")
        views = [self.view(i) for i in sorted(self.items) if self.items[i]]
        conflicted = [v for v in views if v["conflicts"]]
        if conflicted:
            lines += ["## Conflicts to resolve", ""]
            for v in conflicted:
                for field, options in v["conflicts"].items():
                    shown = " | ".join(json.dumps(o["value"], ensure_ascii=False) for o in options)
                    lines.append(f"- {v['alias']} {BT}{field}{BT}: {shown}")
            lines.append("")
        groups: dict[str, list[dict]] = {}
        for v in views:
            groups.setdefault(v["state"], []).append(v)
        rank = lambda s: -1 if s == CONFLICT else STATES.index(s)
        for state in sorted(groups, key=rank):
            lines += [f"## {state} ({len(groups[state])})", ""]
            for v in groups[state]:
                owner = v["fields"].get("owner")
                extra = [f"owner {owner}"] if owner else []
                if v["origins"]:
                    extra.append("originals " + ", ".join(v["origins"]))
                if v["comments"]:
                    extra.append(f"{len(v['comments'])} comments")
                if v["links"]:
                    extra.append("commits " + ", ".join(f"{l['repository']}@{l['commit'][:12]}" for l in v["links"]))
                title = " ".join(str(v["title"]).split()) if v["title"] is not None else "(title in conflict)"
                lines.append(f"- **{v['alias']}** {title}" + (" · " + " · ".join(extra) if extra else ""))
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"


def find_root(explicit: str | None) -> Path:
    chosen = explicit or os.environ.get("WORK_RECORD")
    if chosen:
        root = Path(chosen)
        if not (root / "project.json").is_file():
            raise NoRecord(f"No work record at {root}")
        return root
    here = Path.cwd().resolve()
    for d in (here, *here.parents):
        if d.name == "record" and (d / "project.json").is_file():
            return d
        if (d / "record" / "project.json").is_file():
            return d / "record"
    raise NoRecord("No work record found (pass --root or set WORK_RECORD)")


def default_actor() -> str:
    if os.environ.get("WORK_RECORD_ACTOR"):
        return os.environ["WORK_RECORD_ACTOR"]
    try:
        name = subprocess.run(["git", "config", "user.name"], capture_output=True, text=True).stdout.strip()
    except OSError:
        name = ""
    return name or "unknown"


def _git(cwd, *args) -> str:
    result = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True)
    if result.returncode:
        raise RecordError(f"git {' '.join(args)}: {result.stderr.decode('utf-8', 'replace').strip()}")
    return result.stdout.decode("utf-8", "replace")


def _blob_id(data: bytes, algorithm: str) -> str:
    return hashlib.new(algorithm, b"blob %d\0" % len(data) + data).hexdigest()


def default_bases(record: Record) -> list[str]:
    """HEAD, its parents and ORIG_HEAD: a merged deletion is caught at the merge."""
    try:
        heads = _git(record.root, "rev-parse", "--verify", "-q", "HEAD").split()
    except RecordError:
        return []
    bases = heads + _git(record.root, "rev-parse", "HEAD^@").split()
    try:
        bases += _git(record.root, "rev-parse", "--verify", "-q", "ORIG_HEAD").split()
    except RecordError:
        pass
    return sorted(set(bases))


def check_base(record: Record, base: str) -> list[str]:
    """Every event present at base must still exist, byte for byte."""
    top = Path(_git(record.root, "rev-parse", "--show-toplevel").strip()).resolve()
    try:
        rel = (record.root.resolve() / "items").relative_to(top).as_posix()
    except ValueError:
        raise RecordError(f"{record.root} is not inside its Git repository") from None
    algorithm = "sha256" if _git(top, "rev-parse", "--show-object-format").strip() == "sha256" else "sha1"
    _git(top, "rev-parse", "--verify", "-q", f"{base}^{{commit}}")
    errors = []
    # -z: paths unquoted and NUL-terminated, so non-ASCII project paths match the working tree
    for entry in _git(top, "ls-tree", "-r", "-z", base, "--", rel).split("\0"):
        if not entry:
            continue
        meta, _, path = entry.partition("\t")
        blob = meta.split()[2]
        current = top / path
        name = Path(path).name
        if name.startswith("."):
            continue
        if current.is_file() and _blob_id(current.read_bytes(), algorithm) == blob:
            continue
        # repairing a file that was never a valid event is allowed: no valid history is lost
        old = subprocess.run(["git", "-C", str(top), "cat-file", "blob", blob], capture_output=True).stdout
        if event_problem(old, name, Path(path).parent.name):
            continue
        if not current.is_file():
            errors.append(f"{path}: event removed since {base} (the record is append-only; use tombstone)")
        else:
            errors.append(f"{path}: event changed since {base}")
    return errors


TRAILERS = ("record", "work-item", "plan-ref")
FOREIGN_REF = re.compile(r"([a-z][a-z0-9]*)-[0-9a-f]{8,32}")
ZERO_SHA = re.compile(r"0+")
MAX_PUSH_COMMITS = 500


def item_paths(view: dict) -> list[str]:
    """The optional paths field: patterns, separated by commas or spaces, naming the files an agreement covers."""
    return [p for p in re.split(r"[\s,]+", str(view["fields"].get("paths") or "")) if p]


def covered(patterns: list[str], path: str) -> bool:
    return any(path.startswith(p) if p.endswith("/") else fnmatch.fnmatchcase(path, p) for p in patterns)


def commit_refs(repo: Path, revs: list[str]) -> list[tuple[str, list[str], list[str]]]:
    """(commit, cited references, changed files) for each commit rev-list selects."""
    out = []
    for commit in _git(repo, "rev-list", f"--max-count={MAX_PUSH_COMMITS}", *revs).split():
        refs = []
        for line in _git(repo, "show", "-s", "--format=%(trailers:only,unfold)", commit).splitlines():
            key, sep, value = line.partition(":")
            if sep and key.strip().lower() in TRAILERS:
                refs += [v for v in re.split(r"[\s,]+", value.strip()) if v]
        files = _git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--root", commit)
        out.append((commit, refs, [f for f in files.split("\0") if f]))
    return out


def check_refs(record: Record, repo: Path, revsets: list[list[str]], link: str | None, actor: str) -> int:
    """Cited items must exist; files an open item covers (its paths) need a commit citing it.
    Ordinary work, with no trailer and no covered file, passes without ceremony."""
    problems, cited, touched, links = [], set(), {}, []
    for revs in revsets:
        for commit, refs, files in commit_refs(repo, revs):
            for path in files:
                touched.setdefault(path, commit)
            for ref in refs:
                foreign = FOREIGN_REF.fullmatch(ref.lower())
                if foreign and foreign.group(1) != record.prefix:
                    continue  # an item of another project's record
                try:
                    item = record.resolve(ref)
                except RecordError as exc:
                    problems.append(f"{commit[:12]}: {exc}. Fix the trailer, or record the agreement first: "
                                    'work_record.py new "<what we agreed>" --commit')
                    continue
                cited.add(item)
                links.append((item, commit))
    for item in sorted(record.items):
        view = record.view(item)
        patterns = item_paths(view)
        if not patterns or not view["open"] or item in cited:
            continue
        hit = next((path for path in sorted(touched) if covered(patterns, path)), None)
        if hit:
            title = (view["title"] or "")[:80]
            problems.append(f"{hit} is covered by the agreed item {view['alias']} ({title}): add the trailer "
                            f"'Record: {view['alias']}' to one of the pushed commits (git commit --amend).")
    if link and not problems:
        for item, commit in links:
            if not any(l["repository"] == link and l["commit"] == commit for l in record.view(item)["links"]):
                record.append(item, "link_commit", actor, repository=link, commit=commit)
    for problem in problems:
        _emit(f"work_record: {problem}\n", sys.stderr)
    return 1 if problems else 0


def pre_push_revsets(lines: list[str], repo: Path) -> list[list[str]]:
    """The commits a pre-push hook is about to publish, from its standard input."""
    revsets = []
    for line in lines:
        parts = line.split()
        if len(parts) != 4 or ZERO_SHA.fullmatch(parts[1]):
            continue  # malformed, or a deletion
        local, remote = parts[1], parts[3]
        known = not ZERO_SHA.fullmatch(remote) and subprocess.run(
            ["git", "-C", str(repo), "cat-file", "-e", f"{remote}^{{commit}}"], capture_output=True).returncode == 0
        revsets.append([f"{remote}..{local}"] if known else [local, "--not", "--remotes"])
    return revsets


def commit_item(record: Record, item: str, title: str) -> str:
    """Commit only the new item (and the regenerated summary, where the project keeps one)."""
    paths = [record.root / "items" / item]
    try:
        state = record.state_path()
        if state.is_file():
            _write_atomic(state, record.render_state().encode("utf-8"))
            paths.append(state)
        names = [str(p.resolve()) for p in paths]
        short = title if len(title) <= 60 else title[:59] + "…"
        _git(record.root, "add", "--", *names)
        _git(record.root, "commit", "-q", "--only", "-m", f"Record {alias(record.prefix, item)}: {short}", "--", *names)
        return "commit " + _git(record.root, "rev-parse", "HEAD").strip()
    except (RecordError, OSError) as exc:
        return f"commit none: {str(exc).splitlines()[0] if str(exc) else 'unavailable'}"


PRE_PUSH = """#!/bin/sh
# Installed by work_record.py: agreed work cites its record item (Record: <alias>).
tool={tool}
if [ ! -f "$tool" ]; then
    echo "work record pre-push: $tool not found; push not checked" >&2
    exit 0
fi
exec python3 -I "$tool" --root {root} refs --pre-push --repo "$(git rev-parse --show-toplevel)"
"""

HOOK = """#!/bin/sh
# Installed by work_record.py: refuse silently merged removals of record events.
tool={tool}
if [ ! -f "$tool" ]; then
    echo "work record hook: $tool not found; run work_record.py install-hook again" >&2
    exit 1
fi
python3 -I "$tool" --root {root} check || {{
    echo "work record check failed after merge; inspect before committing (git merge --abort or git reset --merge ORIG_HEAD)" >&2
    exit 1
}}
"""


def _emit(text: str, stream=None):
    """Write UTF-8 whatever the locale."""
    stream = stream or sys.stdout
    if hasattr(stream, "buffer"):
        stream.flush()
        stream.buffer.write(text.encode("utf-8"))
        stream.buffer.flush()
    else:
        stream.write(text)


def _write_atomic(path: Path, data: bytes):
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def main(argv=None) -> int:
    common = Parser(add_help=False)
    common.add_argument("--root", default=argparse.SUPPRESS)
    common.add_argument("--actor", default=argparse.SUPPRESS)
    ap = Parser(description="Distributed work record", parents=[common])
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=Parser)
    add = lambda name: sub.add_parser(name, parents=[common])
    s = add("init")
    s.add_argument("--prefix", required=True)
    s.add_argument("--name", required=True)
    s.add_argument("--plan", action="append", default=[])
    s.add_argument("--progress", action="append", default=[])
    s.add_argument("--project-id")
    s = add("new")
    s.add_argument("title")
    s.add_argument("--origin", action="append", default=[])
    s.add_argument("--owner")
    s.add_argument("--state", default="open")
    s.add_argument("--field", action="append", default=[], help="extra key=value (not title or state)")
    s.add_argument("--item-id", help="keep an existing stable UUID (import)")
    s.add_argument("--commit", action="store_true",
                   help="commit the new item (and STATE.md) in the record's repository")
    for name in ("comment", "set"):
        s = add(name)
        s.add_argument("item")
        if name == "set":
            s.add_argument("field")
        s.add_argument("value" if name == "set" else "text")
        s.add_argument("--origin", action="append", default=[])
    s = add("link-commit")
    s.add_argument("item")
    s.add_argument("repository")
    s.add_argument("commit")
    s = add("tombstone")
    s.add_argument("item")
    s.add_argument("event")
    s = add("list")
    s.add_argument("--all", action="store_true")
    s.add_argument("--json", action="store_true")
    s = add("show")
    s.add_argument("item")
    s = add("ref")
    s.add_argument("item")
    add("conflicts")
    s = add("check")
    s.add_argument("--base", action="append", default=[],
                   help="revision whose events must still exist (default: HEAD, its parents and ORIG_HEAD)")
    s = add("install-hook")
    s.add_argument("--pre-push", metavar="REPO", help="install the refs check as REPO's pre-push hook")
    s = add("refs")
    s.add_argument("revs", nargs="*", help="rev-list arguments, for example origin/main..HEAD")
    s.add_argument("--pre-push", action="store_true", help="read the refs from a pre-push hook's standard input")
    s.add_argument("--repo", default=".")
    s.add_argument("--link", metavar="REPOSITORY", help="record a link_commit event for each cited item")
    s = add("state")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    root_arg = getattr(a, "root", None)
    actor = getattr(a, "actor", None) or default_actor()
    out = []
    try:
        if a.cmd == "init":
            root = Path(root_arg or "record")
            if (root / "project.json").exists():
                raise RecordError(f"{root} already holds a record")
            if not PREFIX.match(a.prefix):
                raise RecordError("prefix: lowercase letters and digits, starting with a letter")
            (root / "items").mkdir(parents=True, exist_ok=True)
            (root / ".gitattributes").write_bytes(b"** -text\n")
            project = {"schema": PROJECT_SCHEMA, "project": a.project_id or str(uuid.uuid4()),
                       "prefix": a.prefix, "name": a.name, "plan": a.plan, "progress": a.progress,
                       "state": "STATE.md"}
            (root / "project.json").write_bytes(
                (json.dumps(project, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
            _emit(f"{root}\n")
            return 0
        if a.cmd == "refs":
            try:
                record = Record(find_root(root_arg))
            except NoRecord as exc:
                _emit(f"work_record: {exc}; references not checked\n", sys.stderr)
                return 0
            revsets = pre_push_revsets(sys.stdin.read().splitlines(), Path(a.repo)) if a.pre_push else [a.revs]
            if not a.pre_push and not a.revs:
                raise UsageError("refs needs revisions (for example origin/main..HEAD) or --pre-push")
            return check_refs(record, Path(a.repo), revsets, a.link, actor)
        record = Record(find_root(root_arg))
        if a.cmd == "new":
            item = str(uuid.UUID(a.item_id)) if a.item_id else str(uuid.uuid4())
            if item in record.items:
                raise RecordError(f"Item {item} already exists")
            fields = {"title": a.title, "state": state_token(a.state)}
            if a.owner:
                fields["owner"] = a.owner
            for pair in a.field:
                key, _, value = pair.partition("=")
                if not FIELD.match(key) or key in ("title", "state"):
                    raise RecordError(f"invalid extra field {key}")
                fields[key] = value
            record.append(item, "create", actor, fields=fields, origins=a.origin)
            out.append(f"{alias(record.prefix, item)} {item}")
            if a.commit:
                out.append(commit_item(record, item, a.title))
        elif a.cmd in ("comment", "set", "link-commit", "tombstone"):
            item = record.resolve(a.item)
            if a.cmd == "comment":
                eid = record.append(item, "comment", actor, text=a.text, origins=a.origin)
            elif a.cmd == "set":
                value = state_token(a.value) if a.field == "state" else a.value
                eid = record.append(item, "set", actor, field=a.field, value=value, origins=a.origin)
            elif a.cmd == "link-commit":
                eid = record.append(item, "link_commit", actor, repository=a.repository, commit=a.commit.lower())
            else:
                target = record.items[item].get(a.event)
                if not target or target["kind"] not in ("comment", "link_commit"):
                    raise RecordError("tombstone withdraws a comment or a commit link of this item; "
                                      "change a field with set")
                eid = record.append(item, "tombstone", actor, target=a.event)
            out.append(eid)
        elif a.cmd == "list":
            views = [record.view(i) for i in sorted(record.items)]
            views = [v for v in views if a.all or v["open"] or v["conflicts"]]
            if a.json:
                keys = ("alias", "item", "title", "state", "open", "conflicts")
                out.append(json.dumps([{k: v[k] for k in keys} for v in views], indent=2, ensure_ascii=False))
            else:
                for v in views:
                    mark = " [conflict: " + ", ".join(v["conflicts"]) + "]" if v["conflicts"] else ""
                    out.append(f"{v['alias']}\t{v['state']}\t{v['title']}{mark}")
        elif a.cmd == "show":
            out.append(json.dumps(record.view(record.resolve(a.item)), indent=2, ensure_ascii=False))
        elif a.cmd == "ref":
            item = record.resolve(a.item)
            if record.item_errors.get(item):
                for e in record.item_errors[item]:
                    _emit(f"work_record: {e}\n", sys.stderr)
                raise NoRecord(f"{alias(record.prefix, item)} fails validation; see specs/work-record.md (repair)")
            if record.errors:
                _emit(f"work_record: warning: {len(record.errors)} validation errors elsewhere in the record; "
                      "run work_record.py check\n", sys.stderr)
            v = record.view(item)
            _emit(json.dumps({k: v[k] for k in ("alias", "item", "title", "state", "open")}, ensure_ascii=False) + "\n")
            return 0 if v["open"] else EXIT_CONFLICT if v["state"] == "conflict" else EXIT_CLOSED
        elif a.cmd == "conflicts":
            for i in sorted(record.items):
                v = record.view(i)
                for field, options in v["conflicts"].items():
                    shown = " | ".join(json.dumps(o["value"], ensure_ascii=False) for o in options)
                    out.append(f"{v['alias']}\t{field}\t{shown}")
        elif a.cmd == "check":
            errors = list(record.errors)
            for base in a.base or default_bases(record):
                errors += check_base(record, base)
            for e in sorted(set(errors)):
                _emit(e + "\n", sys.stderr)
            return 1 if errors else 0
        elif a.cmd == "install-hook":
            repo = Path(a.pre_push) if a.pre_push else record.root
            hooks = Path(_git(repo, "rev-parse", "--git-path", "hooks").strip())
            if not hooks.is_absolute():  # git prints it relative to the directory it ran in
                hooks = (repo / hooks).resolve()
            hooks.mkdir(parents=True, exist_ok=True)
            hook = hooks / ("pre-push" if a.pre_push else "post-merge")
            tool = shlex.quote(str(Path(__file__).resolve()))
            root = shlex.quote(str(record.root.resolve()))
            if hook.exists() and "work_record.py" not in hook.read_text(encoding="utf-8", errors="replace"):
                line = (f"python3 -I {tool} --root {root} refs --pre-push --repo \"$(git rev-parse --show-toplevel)\""
                        if a.pre_push else "work_record.py check")
                raise RecordError(f"{hook} exists; add this line to it by hand: {line}")
            hook.write_text((PRE_PUSH if a.pre_push else HOOK).format(tool=tool, root=root), encoding="utf-8")
            hook.chmod(0o755)
            out.append(str(hook))
        elif a.cmd == "state":
            text = record.render_state().encode("utf-8")
            path = record.state_path()
            if a.check:
                if not path.is_file() or path.read_bytes().replace(b"\r\n", b"\n") != text:
                    _emit(f"{path} is stale; run work_record.py state --write\n", sys.stderr)
                    return 1
            elif a.write:
                _write_atomic(path, text)
            else:
                out.append(text.decode("utf-8").rstrip("\n"))
        if out:
            _emit("\n".join(out) + "\n")
        return 0
    except UsageError as exc:
        _emit(f"work_record: {exc}\n", sys.stderr)
        return EXIT_USAGE
    except NoRecord as exc:
        _emit(f"work_record: {exc}\n", sys.stderr)
        return EXIT_NO_RECORD
    except RecordError as exc:
        _emit(f"work_record: {exc}\n", sys.stderr)
        return EXIT_UNKNOWN


if __name__ == "__main__":
    sys.exit(main())
