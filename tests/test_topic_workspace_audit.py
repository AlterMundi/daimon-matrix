"""Exercise the read-only topic workspace audit against synthetic fixtures."""

import contextlib
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from tools import topic_workspace_audit as audit

SCHEMA = """
CREATE TABLE sessions(
    id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL, thread_id INTEGER NOT NULL,
    session_title TEXT, cwd TEXT NOT NULL, add_dirs_json TEXT NOT NULL,
    busy INTEGER NOT NULL DEFAULT 0, topic_folder TEXT);
CREATE TABLE turns(
    id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL, status TEXT NOT NULL,
    execution_harness TEXT, native_thread_id TEXT);
CREATE TABLE topic_workspace_migrations(
    id TEXT PRIMARY KEY, chat_id INTEGER NOT NULL, thread_id INTEGER NOT NULL,
    human INTEGER NOT NULL, session_id INTEGER NOT NULL, harness TEXT NOT NULL,
    native_session TEXT, previous_cwd TEXT NOT NULL, target_cwd TEXT NOT NULL,
    folder TEXT NOT NULL, repository TEXT, state TEXT NOT NULL,
    committed_after_turn INTEGER, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
"""

NATIVE_A = "11111111-1111-4111-8111-111111111111"
NATIVE_B = "22222222-2222-4222-8222-222222222222"
MIGRATION_PREPARED = "33333333-3333-4333-8333-333333333333"
MIGRATION_COMMITTED = "44444444-4444-4444-8444-444444444444"


class Fixture:
    """One synthetic body: Gateway DB and config, consoles, /proc and a pool."""

    def __init__(self, base: Path, *, tidy: bool):
        self.base = base
        self.root = base / "topics"
        self.shared = base / "shared-checkout"
        self.folder = {n: self.root / f"Topic{n}--100-{n}" for n in (1, 2, 3, 4)}
        for path in (self.shared, *self.folder.values()):
            path.mkdir(parents=True)
        self.db = base / "gateway.sqlite3"
        self.config = base / "gateway.toml"
        self.config.write_text(
            f'db_path = "{self.db.name}"\n\n'
            f'[interaction]\ntopic_workspace_root = "{self.root}"\n'
        )
        self.consoles = base / "dm-claude-console"
        self.proc = base / "proc"
        self.pool = [base / "pool" / name / "config" for name in ("seat-a", "seat-b")]
        conn = sqlite3.connect(self.db)
        conn.executescript(SCHEMA)
        cwd1 = self.folder[1]
        cwd2 = self.folder[2] if tidy else self.shared
        cwd3 = self.folder[3] if tidy else self.shared
        add4 = [] if tidy else [str(self.folder[1] / "notes")]
        rows = [
            (1, 1, str(cwd1), "[]"),
            (2, 2, str(cwd2), "[]"),
            (3, 3, str(cwd3), "[]"),
            (4, 4, str(self.folder[4]), json.dumps(add4)),
        ]
        conn.executemany(
            "INSERT INTO sessions(id,chat_id,thread_id,cwd,add_dirs_json)"
            " VALUES(?,100,?,?,?)",
            [(i, t, c, a) for i, t, c, a in rows],
        )
        conn.executemany(
            "INSERT INTO"
            " turns(id,session_id,status,execution_harness,native_thread_id)"
            " VALUES(?,?,?,?,?)",
            [
                (1, 1, "completed", "claude", NATIVE_A),
                (2, 2, "completed", "codex", None),
                (3, 4, "completed", "claude", NATIVE_B),
            ],
        )
        conn.execute(
            "INSERT INTO topic_workspace_migrations"
            " VALUES(?,100,1,7,1,'claude',?,?,?,?,NULL,'committed',?,'t1','t1')",
            (
                MIGRATION_COMMITTED,
                NATIVE_A,
                str(self.shared),
                str(cwd1),
                str(cwd1),
                1 if not tidy else 0,
            ),
        )
        if not tidy:
            conn.execute(
                "INSERT INTO topic_workspace_migrations"
                " VALUES(?,100,2,7,2,'codex',NULL,?,?,?,NULL,'prepared',NULL,"
                "'t2','t2')",
                (
                    MIGRATION_PREPARED,
                    str(self.shared),
                    str(self.folder[2]),
                    str(self.folder[2]),
                ),
            )
        conn.commit()
        conn.close()
        # Console profile and resident process for session 1.
        profile = self.consoles / "1"
        profile.mkdir(parents=True)
        (profile / "workspace").write_text(str(cwd1 if tidy else self.shared) + "\n")
        (profile / "native-session").write_text(NATIVE_A + "\n")
        pid = self.proc / "4242"
        pid.mkdir(parents=True)
        settings = str(profile / "settings.json")
        (pid / "cmdline").write_bytes(
            b"\0".join(
                [
                    b"claude",
                    b"--resume",
                    NATIVE_A.encode(),
                    b"--settings",
                    settings.encode(),
                ]
            )
            + b"\0"
        )
        os.symlink(cwd1 if tidy else self.shared, pid / "cwd")
        (pid / "environ").write_bytes(
            f"HOME=/home/example\0CLAUDE_CONFIG_DIR={self.pool[0]}\0".encode()
        )
        # A shell wrapper whose one argument names the settings path must not match.
        wrapper = self.proc / "4241"
        wrapper.mkdir()
        (wrapper / "cmdline").write_bytes(
            f"/bin/sh\0-c\0claude --settings {settings}\0".encode()
        )
        os.symlink(self.shared, wrapper / "cwd")
        # Transcripts: session 1 in the matching project of seat A, and, when untidy,
        # still under the shared checkout's project in seat B as well.
        for config in self.pool:
            (config / "projects").mkdir(parents=True)
        good = self.pool[0] / "projects" / audit.project_name(str(cwd1))
        good.mkdir()
        (good / f"{NATIVE_A}.jsonl").write_text("{}\n")
        if not tidy:
            stale = self.pool[1] / "projects" / audit.project_name(str(self.shared))
            stale.mkdir()
            (stale / f"{NATIVE_A}.jsonl").write_text("{}\n")

    def run(self, *extra: str) -> tuple[int, dict, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = audit.main(
                [
                    "--config",
                    str(self.config),
                    "--console-state-dir",
                    str(self.consoles),
                    "--proc-root",
                    str(self.proc),
                    "--claude-config-glob",
                    str(self.base / "pool" / "*" / "config"),
                    "--format",
                    "json",
                    *extra,
                ]
            )
        return code, json.loads(out.getvalue()), out.getvalue()


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TopicWorkspaceAuditTest(unittest.TestCase):
    def test_tidy_body_has_no_violation(self):
        with tempfile.TemporaryDirectory() as directory:
            body = Fixture(Path(directory), tidy=True)
            code, report, _ = body.run()
            self.assertEqual(report["findings"], [], report["findings"])
            self.assertEqual(code, 0)
            self.assertEqual([p["pid"] for p in report["console_processes"]], [4242])

    def test_untidy_body_reports_every_check_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            body = Fixture(Path(directory), tidy=False)
            before = digest(body.db)
            code, report, _ = body.run()
            self.assertEqual(code, 1)
            self.assertEqual(digest(body.db), before)
            self.assertFalse(Path(str(body.db) + "-wal").exists())
            checks = {(f["check"], f["session_id"]) for f in report["findings"]}
            expected = {
                ("duplicate_cwd", 2),
                ("duplicate_cwd", 3),
                ("cwd_outside_workspace_root", 2),
                ("cwd_outside_workspace_root", 3),
                ("add_dir_in_other_topic", 4),
                ("console_cwd_mismatch", 1),
                ("console_profile_workspace_mismatch", 1),
                ("transcript_outside_cwd_project", 1),
                ("transcript_in_several_configs", 1),
                ("migration_prepared", 2),
                ("migration_native_resume_pending", 1),
            }
            self.assertEqual(checks, expected)
            by_check = {f["check"]: f for f in report["findings"]}
            self.assertIn(
                f"topics workspace abort 2 2 {MIGRATION_PREPARED}",
                by_check["migration_prepared"]["next_step"],
            )
            self.assertIn(
                "stop condition",
                by_check["transcript_outside_cwd_project"]["next_step"],
            )
            claude_plan = [
                f
                for f in report["findings"]
                if f["check"] == "duplicate_cwd" and f["session_id"] == 2
            ]
            self.assertIn("topics workspace plan 2 2", claude_plan[0]["next_step"])

    def test_table_output_and_unreadable_input(self):
        with tempfile.TemporaryDirectory() as directory:
            body = Fixture(Path(directory), tidy=False)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = audit.main(
                    [
                        "--db",
                        str(body.db),
                        "--workspace-root",
                        str(body.root),
                        "--no-proc",
                        "--console-state-dir",
                        str(body.consoles),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertIn("duplicate_cwd", out.getvalue())
            err = io.StringIO()
            with (
                contextlib.redirect_stderr(err),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(
                    audit.main(["--db", str(body.base / "missing.sqlite3")]), 2
                )

    def test_project_name_matches_claude_layout(self):
        self.assertEqual(
            audit.project_name("/home/example/.local/a b"), "-home-example--local-a-b"
        )
        long_cwd = "/" + "x" * 300
        self.assertTrue(
            audit.project_matches(
                audit.project_name(long_cwd)[:200] + "-abc123", long_cwd
            )
        )
        self.assertFalse(audit.project_matches("-other", "/other/dir"))


if __name__ == "__main__":
    unittest.main()
