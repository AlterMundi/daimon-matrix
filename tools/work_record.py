#!/usr/bin/env python3
"""Distributed work record: a project's issues as append-only events in Git.

Implements work standard clause 3 (see specs/work-record.md). Every item has a
forge-independent UUID; every change is one immutable event file named by the
hash of its canonical content. Clones exchange events with ordinary Git; two
edits of one field that do not see each other stay an explicit conflict until a
later edit that saw both settles it. STATE.md is generated from the record only.

    work_record.py init --prefix cg --name compaii-goals [--plan F] [--progress F]
    work_record.py new "Title" [--origin ID]... [--owner O] [--state open]
    work_record.py comment ITEM "text"        work_record.py set ITEM FIELD VALUE
    work_record.py link-commit ITEM REPO SHA  work_record.py tombstone ITEM EVENT
    work_record.py list [--all] [--json]      work_record.py show ITEM
    work_record.py ref ITEM                   (exit 0 open, 3 closed, 2 unknown)
    work_record.py check [--base REV]         work_record.py state [--write|--check]

The record is found from --root, $WORK_RECORD or the nearest record/project.json
above the current directory. Standard library only.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import heapq
import json
import os
import re
import subprocess
import sys
import unicodedata
import uuid
from pathlib import Path

EVENT_SCHEMA = "work-record/event/v1"
PROJECT_SCHEMA = "work-record/project/v1"
KINDS = ("create", "set", "comment", "link_commit", "tombstone")
CLOSED = ("done", "withdrawn", "closed")
FIELD = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
PREFIX = re.compile(r"^[a-z][a-z0-9]{0,11}$")
EVENT_ID = re.compile(r"^[0-9a-f]{32}$")
MAX_EVENT = 64 * 1024
BT = "\u0060"


class RecordError(Exception):
    pass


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
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def event_id(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:32]


def alias(prefix: str, item: str) -> str:
    return f"{prefix}-{item.replace('-', '')[:8]}"


class Record:
    def __init__(self, root: Path):
        self.root = root
        self.project = json.loads((root / "project.json").read_text())
        if self.project.get("schema") != PROJECT_SCHEMA:
            raise RecordError("project.json has an unsupported schema")
        self.prefix = self.project["prefix"]
        self.items: dict[str, dict[str, dict]] = {}
        self.errors: list[str] = []
        self._load()

    @property
    def project_dir(self) -> Path:
        return self.root.parent

    def _load(self):
        items = self.root / "items"
        if not items.is_dir():
            return
        for item_dir in sorted(items.iterdir()):
            try:
                item = str(uuid.UUID(item_dir.name))
            except ValueError:
                self.errors.append(f"{item_dir.name}: not an item UUID")
                continue
            if item != item_dir.name:
                self.errors.append(f"{item_dir.name}: item directory is not a canonical UUID")
            events = {}
            for path in sorted(item_dir.iterdir()):
                name = path.name
                if not name.endswith(".json") or not EVENT_ID.match(name[:-5]):
                    self.errors.append(f"{item_dir.name}/{name}: not an event file")
                    continue
                raw = path.read_bytes()
                try:
                    event = json.loads(raw)
                    ok = canonical(event) == raw and event_id(raw) == name[:-5]
                except (ValueError, TypeError):
                    ok = False
                if not ok or len(raw) > MAX_EVENT:
                    self.errors.append(f"{item_dir.name}/{name}: content does not match its id")
                    continue
                problem = self._invalid(event, item)
                if problem:
                    self.errors.append(f"{item_dir.name}/{name}: {problem}")
                    continue
                events[name[:-5]] = event
            creates = [i for i, e in events.items() if e["kind"] == "create"]
            if len(creates) != 1:
                self.errors.append(f"{alias(self.prefix, item)}: {len(creates)} create events (exactly one required)")
            for eid, event in events.items():
                for parent in event["parents"]:
                    if parent not in events:
                        self.errors.append(f"{alias(self.prefix, item)}/{eid}: missing parent {parent}")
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
        if kind == "tombstone" and not EVENT_ID.match(str(event.get("target"))):
            return "tombstone needs a target event"
        return None

    def resolve(self, ref: str) -> str:
        ref = ref.strip()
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
                "state": "conflict" if "state" in conflicts else state,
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
        problem = self._invalid(json.loads(raw), item)
        if problem:
            raise RecordError(problem)
        if len(raw) > MAX_EVENT:
            raise RecordError("event too large")
        eid = event_id(raw)
        directory = self.root / "items" / item
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{eid}.json"
        if not path.exists():
            tmp = directory / f".{eid}.tmp"
            tmp.write_bytes(raw)
            os.replace(tmp, path)
        self.items.setdefault(item, {})[eid] = json.loads(raw)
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
                digest = hashlib.sha256(path.read_bytes()).hexdigest()[:16] if path.is_file() else "missing"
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
        rank = lambda s: (s in CLOSED, s not in ("conflict", "in-progress"), s)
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
                lines.append(f"- **{v['alias']}** {v['title']}" + (" · " + " · ".join(extra) if extra else ""))
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"


def find_root(explicit: str | None) -> Path:
    chosen = explicit or os.environ.get("WORK_RECORD")
    if chosen:
        root = Path(chosen)
        if not (root / "project.json").is_file():
            raise RecordError(f"No work record at {root}")
        return root
    here = Path.cwd().resolve()
    for d in (here, *here.parents):
        if d.name == "record" and (d / "project.json").is_file():
            return d
        if (d / "record" / "project.json").is_file():
            return d / "record"
    raise RecordError("No work record found (pass --root or set WORK_RECORD)")


def default_actor() -> str:
    if os.environ.get("WORK_RECORD_ACTOR"):
        return os.environ["WORK_RECORD_ACTOR"]
    try:
        name = subprocess.run(["git", "config", "user.name"], capture_output=True, text=True).stdout.strip()
    except OSError:
        name = ""
    return name or "unknown"


def check_base(record: Record, base: str) -> list[str]:
    """Every event present at base must still exist, byte for byte."""
    git = ["git", "-C", str(record.root)]
    top = Path(subprocess.run([*git, "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                              check=True).stdout.strip()).resolve()
    rel = (record.root.resolve() / "items").relative_to(top).as_posix()
    listed = subprocess.run(["git", "-C", str(top), "ls-tree", "-r", "--name-only", base, "--", rel],
                            capture_output=True, text=True, check=True).stdout.split()
    errors = []
    for path in listed:
        old = subprocess.run(["git", "-C", str(top), "show", f"{base}:{path}"], capture_output=True,
                             check=True).stdout
        current = top / path
        if not current.is_file():
            errors.append(f"{path}: event removed since {base} (the record is append-only; use tombstone)")
        elif current.read_bytes() != old:
            errors.append(f"{path}: event changed since {base}")
    return errors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Distributed work record")
    ap.add_argument("--root")
    ap.add_argument("--actor")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init")
    s.add_argument("--prefix", required=True)
    s.add_argument("--name", required=True)
    s.add_argument("--plan", action="append", default=[])
    s.add_argument("--progress", action="append", default=[])
    s.add_argument("--project-id")
    s = sub.add_parser("new")
    s.add_argument("title")
    s.add_argument("--origin", action="append", default=[])
    s.add_argument("--owner")
    s.add_argument("--state", default="open")
    s.add_argument("--field", action="append", default=[], help="extra key=value")
    s.add_argument("--item-id", help="keep an existing stable UUID (import)")
    for name in ("comment", "set"):
        s = sub.add_parser(name)
        s.add_argument("item")
        if name == "set":
            s.add_argument("field")
        s.add_argument("value" if name == "set" else "text")
        s.add_argument("--origin", action="append", default=[])
    s = sub.add_parser("link-commit")
    s.add_argument("item")
    s.add_argument("repository")
    s.add_argument("commit")
    s = sub.add_parser("tombstone")
    s.add_argument("item")
    s.add_argument("event")
    s = sub.add_parser("list")
    s.add_argument("--all", action="store_true")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("show")
    s.add_argument("item")
    s = sub.add_parser("ref")
    s.add_argument("item")
    sub.add_parser("conflicts")
    s = sub.add_parser("check")
    s.add_argument("--base")
    s = sub.add_parser("state")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    actor = a.actor or default_actor()
    try:
        if a.cmd == "init":
            root = Path(a.root or "record")
            if (root / "project.json").exists():
                raise RecordError(f"{root} already holds a record")
            if not PREFIX.match(a.prefix):
                raise RecordError("prefix: lowercase letters and digits, starting with a letter")
            (root / "items").mkdir(parents=True, exist_ok=True)
            (root / ".gitattributes").write_text("** -text\n")
            project = {"schema": PROJECT_SCHEMA, "project": a.project_id or str(uuid.uuid4()),
                       "prefix": a.prefix, "name": a.name, "plan": a.plan, "progress": a.progress,
                       "state": "STATE.md"}
            (root / "project.json").write_text(json.dumps(project, indent=2, sort_keys=True,
                                                          ensure_ascii=False) + "\n")
            print(root)
            return 0
        record = Record(find_root(a.root))
        if a.cmd == "new":
            item = str(uuid.UUID(a.item_id)) if a.item_id else str(uuid.uuid4())
            if item in record.items:
                raise RecordError(f"Item {item} already exists")
            fields = {"title": a.title, "state": a.state}
            if a.owner:
                fields["owner"] = a.owner
            for pair in a.field:
                key, _, value = pair.partition("=")
                if not FIELD.match(key):
                    raise RecordError(f"invalid field {key}")
                fields[key] = value
            record.append(item, "create", actor, fields=fields, origins=a.origin)
            print(alias(record.prefix, item), item)
        elif a.cmd in ("comment", "set", "link-commit", "tombstone"):
            item = record.resolve(a.item)
            if a.cmd == "comment":
                eid = record.append(item, "comment", actor, text=a.text, origins=a.origin)
            elif a.cmd == "set":
                eid = record.append(item, "set", actor, field=a.field, value=a.value, origins=a.origin)
            elif a.cmd == "link-commit":
                eid = record.append(item, "link_commit", actor, repository=a.repository, commit=a.commit.lower())
            else:
                target = record.items[item].get(a.event)
                if not target or target["kind"] == "create":
                    raise RecordError("tombstone targets an existing non-create event of this item")
                eid = record.append(item, "tombstone", actor, target=a.event)
            print(eid)
        elif a.cmd == "list":
            views = [record.view(i) for i in sorted(record.items)]
            views = [v for v in views if a.all or v["open"] or v["conflicts"]]
            if a.json:
                keys = ("alias", "item", "title", "state", "open", "conflicts")
                print(json.dumps([{k: v[k] for k in keys} for v in views], indent=2, ensure_ascii=False))
            else:
                for v in views:
                    mark = " [conflict: " + ", ".join(v["conflicts"]) + "]" if v["conflicts"] else ""
                    print(f"{v['alias']}\t{v['state']}\t{v['title']}{mark}")
        elif a.cmd == "show":
            print(json.dumps(record.view(record.resolve(a.item)), indent=2, ensure_ascii=False))
        elif a.cmd == "ref":
            try:
                item = record.resolve(a.item)
            except RecordError as exc:
                print(f"work_record: {exc}", file=sys.stderr)
                return 2
            v = record.view(item)
            print(json.dumps({k: v[k] for k in ("alias", "item", "title", "state", "open")}, ensure_ascii=False))
            return 0 if v["open"] else 3
        elif a.cmd == "conflicts":
            for i in sorted(record.items):
                v = record.view(i)
                for field, options in v["conflicts"].items():
                    shown = " | ".join(json.dumps(o["value"], ensure_ascii=False) for o in options)
                    print(f"{v['alias']}\t{field}\t{shown}")
        elif a.cmd == "check":
            errors = list(record.errors)
            if a.base:
                errors += check_base(record, a.base)
            for e in errors:
                print(e, file=sys.stderr)
            return 1 if errors else 0
        elif a.cmd == "state":
            text = record.render_state()
            path = record.state_path()
            if a.check:
                if not path.is_file() or path.read_text() != text:
                    print(f"{path} is stale; run work_record.py state --write", file=sys.stderr)
                    return 1
            elif a.write:
                path.write_text(text)
            else:
                sys.stdout.write(text)
        return 0
    except RecordError as exc:
        print(f"work_record: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
