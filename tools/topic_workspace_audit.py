#!/usr/bin/env python3
"""Read-only audit of Gateway topic workspaces on one daimon body.

Every topic should execute in its own permanent folder under the configured
topic workspace root (work standard, clause 1). This tool checks that claim
against the receiving body's actual state without changing anything:

1. sessions that share one working directory, or one topic folder;
2. sessions whose working directory is outside the configured root;
3. extra directories (add_dirs_json) that point into another topic's folder;
4. resident Claude console processes whose /proc cwd, or whose console profile
   "workspace" file, differs from the session's working directory in the DB;
5. Claude native transcripts located under a project directory that does not
   match the session's working directory, in every Claude configuration
   directory of the pool (one native session may exist in several);
6. unfinished topic workspace migrations ("prepared") and committed ones
   whose native resume is still pending (a violation for Claude, a warning for
   Codex, whose next turn on the same thread completes the move).

The Gateway database is opened with SQLite mode=ro. Nothing is written, no
process is signalled and no Gateway control is invoked. For each violation
the report prints the supported owner-control command an operator would run
next; running it is a separate, deliberate step (see
docs/runbooks/topic-workspace-tidy.md).

Exit status: 0 when no violation is found, 1 when at least one is, 2 when the
inputs cannot be read.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sqlite3
import sys
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.request import pathname2url

SCHEMA = "daimon.topic-workspace-audit/v1"
CONSOLE_SETTINGS = re.compile(r"(?:^|/)dm-claude-console/(\d+)/settings\.json$")
# Claude Code names a project directory after the working directory with every
# non-alphanumeric character replaced by "-". Very long names are truncated
# and given a hash suffix; for those only the stable prefix is compared.
PROJECT_NAME_LIMIT = 200
CONTROL = "daimon-gateway --control GATEWAY_CONFIG"


@dataclass
class Finding:
    check: str
    severity: str  # "violation", "warning" or "info"
    detail: str
    session_id: int | None = None
    topic: int | None = None
    next_step: str | None = None
    evidence: dict = field(default_factory=dict)


@dataclass
class Session:
    id: int
    chat_id: int
    topic: int
    title: str | None
    cwd: str
    add_dirs: list[str]
    topic_folder: str | None
    harness: str | None
    claude_native: str | None
    busy: bool


def project_name(cwd: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "-", cwd)


def project_matches(directory_name: str, cwd: str) -> bool:
    expected = project_name(cwd)
    if len(expected) <= PROJECT_NAME_LIMIT:
        return directory_name == expected
    return directory_name.startswith(expected[:PROJECT_NAME_LIMIT])


def norm(path: str) -> str:
    return os.path.normpath(path) if path else path


def inside(path: str, root: str) -> bool:
    path, root = norm(path), norm(root)
    return path == root or path.startswith(root.rstrip("/") + "/")


def folder_of(session: Session, root: str | None) -> str | None:
    """The topic folder: the claimed folder, else the root child holding cwd."""
    if session.topic_folder:
        return norm(session.topic_folder)
    if root and inside(session.cwd, root) and norm(session.cwd) != norm(root):
        relative = os.path.relpath(norm(session.cwd), norm(root))
        return os.path.join(norm(root), relative.split(os.sep)[0])
    return None


def load_config(path: Path) -> tuple[str | None, str | None]:
    with path.open("rb") as handle:
        config = tomllib.load(handle)
    db = config.get("db_path")
    root = (config.get("interaction") or {}).get("topic_workspace_root")
    if db and not os.path.isabs(db):
        db = str(path.parent / db)
    return db, root


def open_readonly(db: str) -> sqlite3.Connection:
    if not Path(db).is_file():
        raise FileNotFoundError(f"Gateway database not found: {db}")
    conn = sqlite3.connect(f"file:{pathname2url(db)}?mode=ro", uri=True)
    conn.execute("PRAGMA query_only=ON")
    return conn


def columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def read_sessions(conn: sqlite3.Connection) -> list[Session]:
    have = columns(conn, "sessions")
    turn_columns = columns(conn, "turns")
    optional = [c for c in ("session_title", "topic_folder", "busy") if c in have]
    rows = conn.execute(
        "SELECT id,chat_id,thread_id,cwd,add_dirs_json"
        + "".join(f",{c}" for c in optional)
        + " FROM sessions ORDER BY id"
    ).fetchall()
    tracked = {"execution_harness", "native_thread_id"} <= turn_columns
    sessions = []
    for row in rows:
        values = dict(
            zip(
                ("id", "chat_id", "thread_id", "cwd", "add_dirs_json", *optional),
                row,
                strict=True,
            )
        )
        try:
            add_dirs = [
                str(item) for item in json.loads(values["add_dirs_json"] or "[]")
            ]
        except json.JSONDecodeError:
            add_dirs = []
        harness = native = None
        if tracked:
            last = conn.execute(
                "SELECT execution_harness FROM turns WHERE session_id=? AND"
                " execution_harness IS NOT NULL"
                " ORDER BY id DESC LIMIT 1",
                (values["id"],),
            ).fetchone()
            harness = last[0] if last else None
            found = conn.execute(
                "SELECT native_thread_id FROM turns WHERE session_id=? AND"
                " execution_harness='claude'"
                " AND native_thread_id IS NOT NULL ORDER BY id DESC LIMIT 1",
                (values["id"],),
            ).fetchone()
            native = found[0] if found else None
        sessions.append(
            Session(
                id=values["id"],
                chat_id=values["chat_id"],
                topic=values["thread_id"],
                title=values.get("session_title"),
                cwd=values["cwd"],
                add_dirs=add_dirs,
                topic_folder=values.get("topic_folder"),
                harness=harness,
                claude_native=native,
                busy=bool(values.get("busy") or 0),
            )
        )
    return sessions


def plan_step(session: Session) -> str:
    if session.topic <= 0:
        return (
            "not addressable: the root chat (topic 0) cannot be named by"
            " topics workspace controls"
        )
    if session.harness not in (None, "claude", "codex"):
        return f"refused by prepare: harness {session.harness} is not supported"
    if session.harness == "claude" and session.claude_native:
        return (
            f"{CONTROL} topics workspace plan {session.topic} {session.id}"
            " [CANONICAL_REPO]"
            "  -- Claude topic with a native session: do not prepare/commit until"
            " relocation"
            " is qualified (runbook stop condition)"
        )
    return (
        f"{CONTROL} topics workspace plan {session.topic} {session.id}"
        " [CANONICAL_REPO]; then"
        f" prepare/commit {session.topic} {session.id} MIGRATION_ID"
    )


def check_layout(sessions: list[Session], root: str | None) -> list[Finding]:
    found: list[Finding] = []
    if not root:
        found.append(
            Finding(
                "workspace_root_unconfigured",
                "violation",
                "interaction.topic_workspace_root is not configured; topics cannot"
                " have permanent folders",
                next_step="configure interaction.topic_workspace_root in the"
                " Gateway configuration",
            )
        )
    by_cwd: dict[str, list[Session]] = {}
    for session in sessions:
        by_cwd.setdefault(norm(session.cwd), []).append(session)
    for cwd, group in sorted(by_cwd.items()):
        if len(group) < 2:
            continue
        for session in group:
            found.append(
                Finding(
                    "duplicate_cwd",
                    "violation",
                    f"working directory shared by {len(group)} sessions",
                    session.id,
                    session.topic,
                    plan_step(session),
                    {"cwd": cwd, "sessions": [s.id for s in group]},
                )
            )
    by_folder: dict[str, list[Session]] = {}
    for session in sessions:
        folder = folder_of(session, root)
        if folder:
            by_folder.setdefault(folder, []).append(session)
    for folder, group in sorted(by_folder.items()):
        if len({norm(s.cwd) for s in group}) < 2:
            continue  # one shared cwd is already reported as duplicate_cwd
        for session in group:
            found.append(
                Finding(
                    "shared_topic_folder",
                    "violation",
                    f"topic folder used by {len(group)} sessions",
                    session.id,
                    session.topic,
                    plan_step(session),
                    {"folder": folder, "sessions": [s.id for s in group]},
                )
            )
    if root:
        for session in sessions:
            if not inside(session.cwd, root) or norm(session.cwd) == norm(root):
                found.append(
                    Finding(
                        "cwd_outside_workspace_root",
                        "violation",
                        "working directory is not inside a topic folder under the"
                        " workspace root",
                        session.id,
                        session.topic,
                        plan_step(session),
                        {"cwd": session.cwd, "root": root},
                    )
                )
    folders = {s.id: folder_of(s, root) for s in sessions}
    for session in sessions:
        for extra in session.add_dirs:
            for other in sessions:
                folder = folders[other.id]
                if (
                    other.id != session.id
                    and folder
                    and folder != folders[session.id]
                    and inside(extra, folder)
                ):
                    found.append(
                        Finding(
                            "add_dir_in_other_topic",
                            "violation",
                            "extra directory points into the folder of session"
                            f" {other.id}",
                            session.id,
                            session.topic,
                            "remove the extra directory through the owning Gateway"
                            " control and work"
                            " from an own checkout instead",
                            {
                                "add_dir": extra,
                                "other_session": other.id,
                                "other_folder": folder,
                            },
                        )
                    )
    return found


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None


def console_processes(proc_root: Path) -> list[dict]:
    """Processes started with --settings .../dm-claude-console/ID/settings.json.

    Matching an exact argument keeps shell wrappers (whose whole command is one
    argument) and forwarders out; only the Claude process itself matches.
    """
    found = []
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return found
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        argv = [part.decode("utf-8", "replace") for part in raw if part]
        session = None
        for index, token in enumerate(argv[:-1]):
            if token == "--settings":
                match = CONSOLE_SETTINGS.search(argv[index + 1])
                if match:
                    session = int(match.group(1))
        if session is None:
            continue
        try:
            cwd = os.readlink(entry / "cwd")
        except OSError:
            cwd = None
        config_dir = None
        try:
            for item in (entry / "environ").read_bytes().split(b"\0"):
                if item.startswith(b"CLAUDE_CONFIG_DIR="):
                    config_dir = item.split(b"=", 1)[1].decode("utf-8", "replace")
        except OSError:
            pass
        found.append(
            {
                "pid": int(entry.name),
                "session_id": session,
                "cwd": cwd,
                "config_dir": config_dir,
            }
        )
    return sorted(found, key=lambda item: item["pid"])


def console_profiles(state_dir: Path) -> dict[int, dict]:
    profiles: dict[int, dict] = {}
    try:
        entries = list(state_dir.iterdir())
    except OSError:
        return profiles
    for entry in entries:
        if entry.name.isdigit() and entry.is_dir():
            profiles[int(entry.name)] = {
                "workspace": read_text(entry / "workspace"),
                "native_session": read_text(entry / "native-session"),
                "transcript_path": read_text(entry / "transcript-path"),
            }
    return profiles


def check_consoles(
    sessions: list[Session], processes: list[dict], profiles: dict[int, dict]
) -> list[Finding]:
    found: list[Finding] = []
    by_id = {s.id: s for s in sessions}
    for process in processes:
        session = by_id.get(process["session_id"])
        if session is None:
            found.append(
                Finding(
                    "console_without_session",
                    "warning",
                    "resident console names a session that is not in the Gateway"
                    " database",
                    process["session_id"],
                    evidence=process,
                )
            )
            continue
        cwd = (process["cwd"] or "").removesuffix(" (deleted)")
        if norm(cwd) != norm(session.cwd):
            found.append(
                Finding(
                    "console_cwd_mismatch",
                    "violation",
                    "resident Claude console runs in a directory other than the"
                    " session's working directory",
                    session.id,
                    session.topic,
                    "stop condition: commit no further Claude migrations; the owning"
                    " console worker"
                    " must close and resume this console, not an operator by hand",
                    {**process, "db_cwd": session.cwd},
                )
            )
    for session_id, profile in sorted(profiles.items()):
        session = by_id.get(session_id)
        if session is None or profile["workspace"] is None:
            continue
        if norm(profile["workspace"]) != norm(session.cwd):
            found.append(
                Finding(
                    "console_profile_workspace_mismatch",
                    "violation",
                    "console profile workspace differs from the session's working"
                    " directory",
                    session.id,
                    session.topic,
                    "the console worker profile must select the committed directory"
                    " before the next turn",
                    {"profile_workspace": profile["workspace"], "db_cwd": session.cwd},
                )
            )
    return found


def config_dirs_from(
    explicit: list[str],
    patterns: list[str],
    processes: list[dict],
    profiles: dict[int, dict],
) -> list[str]:
    dirs = {os.path.expanduser(d) for d in explicit}
    for pattern in patterns:
        dirs.update(glob.glob(os.path.expanduser(pattern)))
    dirs.update(p["config_dir"] for p in processes if p["config_dir"])
    for profile in profiles.values():
        path = profile.get("transcript_path") or ""
        if "/projects/" in path:
            dirs.add(path.split("/projects/", 1)[0])
    return sorted({norm(d) for d in dirs if Path(d, "projects").is_dir()})


def transcript_index(
    config_dirs: list[str], wanted: set[str]
) -> dict[str, list[tuple[str, str]]]:
    index: dict[str, list[tuple[str, str]]] = {}
    for config_dir in config_dirs:
        for project in sorted(Path(config_dir, "projects").iterdir()):
            if not project.is_dir():
                continue
            try:
                names = os.listdir(project)
            except OSError:
                continue
            for name in names:
                if name.endswith(".jsonl") and name[:-6] in wanted:
                    index.setdefault(name[:-6], []).append((config_dir, project.name))
    return index


def check_transcripts(
    sessions: list[Session], profiles: dict[int, dict], config_dirs: list[str]
) -> list[Finding]:
    found: list[Finding] = []
    natives: dict[str, Session] = {}
    for session in sessions:
        for native in (
            session.claude_native,
            (profiles.get(session.id) or {}).get("native_session"),
        ):
            if native:
                natives.setdefault(native, session)
    index = transcript_index(config_dirs, set(natives))
    for native, session in sorted(
        natives.items(), key=lambda item: (item[1].id, item[0])
    ):
        locations = index.get(native, [])
        stale = [loc for loc in locations if not project_matches(loc[1], session.cwd)]
        holders = sorted({loc[0] for loc in locations})
        if stale:
            found.append(
                Finding(
                    "transcript_outside_cwd_project",
                    "violation",
                    f"native transcript in {len(stale)} project directory(ies) not"
                    " matching the working directory",
                    session.id,
                    session.topic,
                    "stop condition: relocation has not covered this transcript;"
                    " commit no further"
                    " Claude migrations until relocation is qualified for resident"
                    " consoles and"
                    " multi-config pools",
                    {
                        "native_session": native,
                        "expected_project": project_name(session.cwd),
                        "stale": [{"config_dir": c, "project": p} for c, p in stale],
                    },
                )
            )
        if len(holders) > 1:
            found.append(
                Finding(
                    "transcript_in_several_configs",
                    "warning",
                    f"native transcript exists in {len(holders)} Claude configuration"
                    " directories",
                    session.id,
                    session.topic,
                    "a single-configuration relocation does not cover the other copies",
                    {"native_session": native, "config_dirs": holders},
                )
            )
    return found


def check_migrations(
    conn: sqlite3.Connection, sessions: list[Session]
) -> list[Finding]:
    found: list[Finding] = []
    tables = {
        row[0]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    if "topic_workspace_migrations" not in tables:
        return found
    by_id = {s.id: s for s in sessions}
    rows = conn.execute(
        "SELECT"
        " id,thread_id,session_id,harness,native_session,target_cwd,state,"
        "committed_after_turn"
        " FROM topic_workspace_migrations WHERE state IN ('prepared','committed')"
        " ORDER BY created_at,id"
    ).fetchall()
    for migration, topic, session_id, harness, native, target, state, marker in rows:
        evidence = {
            "migration_id": migration,
            "harness": harness,
            "native_session": native,
            "target_cwd": target,
        }
        if state == "prepared":
            step = f"{CONTROL} topics workspace abort {topic} {session_id} {migration}"
            if not (harness == "claude" and native):
                step += (
                    "  (or finish it: topics workspace commit"
                    f" {topic} {session_id} {migration})"
                )
            found.append(
                Finding(
                    "migration_prepared",
                    "violation",
                    "prepared migration is not finished",
                    session_id,
                    topic,
                    step,
                    evidence,
                )
            )
            continue
        session = by_id.get(session_id)
        if session and norm(session.cwd) != norm(target):
            found.append(
                Finding(
                    "migration_cwd_drift",
                    "violation",
                    "committed migration target differs from the current working"
                    " directory",
                    session_id,
                    topic,
                    f"{CONTROL} topics workspace plan {topic} {session_id}",
                    {**evidence, "db_cwd": session.cwd},
                )
            )
        if native:
            resumed = conn.execute(
                "SELECT EXISTS(SELECT 1 FROM turns WHERE session_id=? AND id>? AND"
                " status='completed'"
                " AND native_thread_id=?)",
                (session_id, marker or 0, native),
            ).fetchone()[0]
            if not resumed:
                # A pending Claude resume is the observed relocation stop condition;
                # a pending Codex resume only awaits the next turn on the same thread.
                found.append(
                    Finding(
                        "migration_native_resume_pending",
                        "violation" if harness == "claude" else "warning",
                        "committed migration: no completed turn of the same native"
                        " session since the commit",
                        session_id,
                        topic,
                        f"{CONTROL} topics workspace abort {topic} {session_id}"
                        f" {migration}"
                        "  (only while no turn has been admitted since the commit;"
                        " otherwise recover forward)",
                        evidence,
                    )
                )
    return found


def audit(args: argparse.Namespace) -> dict:
    db, root = args.db, args.workspace_root
    if args.config:
        configured_db, configured_root = load_config(
            Path(os.path.expanduser(args.config))
        )
        db = db or configured_db
        root = root or configured_root
    if not db:
        raise ValueError("no database: pass --config with db_path, or --db")
    conn = open_readonly(os.path.expanduser(db))
    try:
        sessions = read_sessions(conn)
        findings = check_layout(sessions, root)
        processes = [] if args.no_proc else console_processes(Path(args.proc_root))
        profiles = console_profiles(Path(os.path.expanduser(args.console_state_dir)))
        findings += check_consoles(sessions, processes, profiles)
        config_dirs = config_dirs_from(
            args.claude_config_dir, args.claude_config_glob, processes, profiles
        )
        findings += check_transcripts(sessions, profiles, config_dirs)
        findings += check_migrations(conn, sessions)
    finally:
        conn.close()
    return {
        "schema": SCHEMA,
        "mode": "check (read-only)",
        "workspace_root": root,
        "sessions": [
            {
                "session_id": s.id,
                "topic": s.topic,
                "harness": s.harness,
                "cwd": s.cwd,
                "claude_native": s.claude_native,
            }
            for s in sessions
        ],
        "console_processes": processes,
        "claude_config_dirs": config_dirs,
        "findings": [asdict(f) for f in findings],
        "summary": {
            "sessions": len(sessions),
            "violations": sum(1 for f in findings if f.severity == "violation"),
            "warnings": sum(1 for f in findings if f.severity == "warning"),
            "by_check": {
                check: sum(1 for f in findings if f.check == check)
                for check in sorted({f.check for f in findings})
            },
        },
    }


def table(report: dict) -> str:
    lines = [f"{'SEVERITY':<10} {'CHECK':<35} {'SESSION':>7} {'TOPIC':>9}  DETAIL"]
    for f in report["findings"]:
        session = "" if f["session_id"] is None else str(f["session_id"])
        topic = "" if f["topic"] is None else str(f["topic"])
        lines.append(
            f"{f['severity']:<10} {f['check']:<35} {session:>7} {topic:>9} "
            f" {f['detail']}"
        )
        if f["next_step"]:
            lines.append(f"{'':<10} next: {f['next_step']}")
    summary = report["summary"]
    lines.append("")
    lines.append(
        f"{summary['sessions']} sessions, {summary['violations']} violations,"
        f" {summary['warnings']} warnings"
    )
    for check, count in summary["by_check"].items():
        lines.append(f"  {check}: {count}")
    return "\n".join(lines)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Read-only audit of Gateway topic workspaces on one body."
    )
    p.add_argument(
        "--config",
        help="Gateway TOML configuration (db_path, interaction.topic_workspace_root)",
    )
    p.add_argument("--db", help="Gateway SQLite database (overrides db_path)")
    p.add_argument(
        "--workspace-root", help="topic workspace root (overrides the configuration)"
    )
    p.add_argument(
        "--console-state-dir",
        default=os.path.join("~", ".local", "state", "dm-claude-console"),
        help="directory holding Claude console profiles named by session id",
    )
    p.add_argument(
        "--claude-config-dir",
        action="append",
        default=[],
        help="a Claude configuration directory (repeatable)",
    )
    p.add_argument(
        "--claude-config-glob",
        action="append",
        default=[],
        help="glob of Claude configuration directories, such as every pool member"
        " (repeatable)",
    )
    p.add_argument("--proc-root", default="/proc", help=argparse.SUPPRESS)
    p.add_argument(
        "--no-proc", action="store_true", help="skip the running-process check"
    )
    p.add_argument("--format", choices=("table", "json"), default="table")
    p.add_argument("--json-out", help="also write the JSON report to this file")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        report = audit(args)
    except (OSError, ValueError, sqlite3.Error, tomllib.TOMLDecodeError) as error:
        print(f"topic_workspace_audit: {error}", file=sys.stderr)
        return 2
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    print(json.dumps(report, indent=2) if args.format == "json" else table(report))
    return 1 if report["summary"]["violations"] else 0


if __name__ == "__main__":
    sys.exit(main())
