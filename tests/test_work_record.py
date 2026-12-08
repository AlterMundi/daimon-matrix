"""Work standard clause 3 acceptance: a distributed work record without a forge."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools" / "work_record.py"
ENV = {
    "GIT_AUTHOR_NAME": "tester", "GIT_AUTHOR_EMAIL": "tester@example.invalid",
    "GIT_COMMITTER_NAME": "tester", "GIT_COMMITTER_EMAIL": "tester@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
}


class Clone:
    def __init__(self, path: Path, actor: str):
        self.path, self.actor = path, actor

    def git(self, *args, check=True):
        return subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
                              cwd=self.path, env={**os.environ, **ENV}, capture_output=True, text=True, check=check)

    def tool(self, *args, check=True):
        result = subprocess.run([sys.executable, "-I", str(TOOL), "--root", str(self.path / "record"),
                                 "--actor", self.actor, *args], capture_output=True, text=True,
                                env={**os.environ, **ENV}, cwd=self.path)
        if check and result.returncode:
            raise AssertionError(result.stderr)
        return result

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def bundle_to(self, other: "Clone", name: str):
        bundle = self.path.parent / f"{name}.bundle"
        self.git("bundle", "create", str(bundle), "main")
        other.git("fetch", "-q", str(bundle), f"main:refs/peer/{name}")
        other.git("merge", "-q", "--no-edit", f"refs/peer/{name}")


class WorkRecordAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        origin = Clone(self.tmp / "origin", "founder")
        origin.path.mkdir()
        origin.git("init", "-q")
        (origin.path / "PLAN.md").write_text("# Plan\n")
        subprocess.run([sys.executable, "-I", str(TOOL), "--root", str(origin.path / "record"), "init",
                        "--prefix", "wr", "--name", "acceptance", "--plan", "PLAN.md"], check=True, capture_output=True)
        self.first = origin.tool("new", "First issue", "--origin", "human-1", "--owner", "a").stdout.split()[1]
        self.second = origin.tool("new", "Second issue").stdout.split()[1]
        origin.tool("comment", self.first, "Initial discussion")
        origin.tool("link-commit", self.first, "example/repo", "0123456789abcdef")
        origin.commit("seed record")
        self.a = Clone(self.tmp / "a", "alpha")
        self.b = Clone(self.tmp / "b", "beta")
        for clone in (self.a, self.b):
            subprocess.run(["git", "clone", "-q", "--no-local", str(origin.path), str(clone.path)],
                           check=True, env={**os.environ, **ENV}, capture_output=True)
            clone.git("remote", "remove", "origin")
        shutil.rmtree(origin.path)  # the original server is gone

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def listing(self, clone):
        return json.loads(clone.tool("list", "--json").stdout)

    def show(self, clone, item):
        return json.loads(clone.tool("show", item).stdout)

    def exchange(self):
        self.a.bundle_to(self.b, "a")
        self.b.bundle_to(self.a, "b")

    def test_clones_recover_issues_without_forge_or_server(self):
        for clone in (self.a, self.b):
            items = self.listing(clone)
            self.assertEqual(sorted(i["title"] for i in items), ["First issue", "Second issue"])
            first = self.show(clone, self.first)
            self.assertEqual([c["text"] for c in first["comments"]], ["Initial discussion"])
            self.assertEqual(first["links"], [{"repository": "example/repo", "commit": "0123456789abcdef"}])
            self.assertEqual(clone.tool("check").returncode, 0)

    def test_offline_edits_merge_with_explicit_conflict_and_identical_state(self):
        self.a.tool("set", self.first, "state", "blocked")
        self.a.tool("comment", self.first, "alpha offline note")
        self.a.tool("set", self.first, "owner", "same")
        self.a.commit("alpha offline")
        self.b.tool("set", self.first, "state", "done")
        self.b.tool("comment", self.first, "beta offline note")
        self.b.tool("set", self.first, "owner", "same")
        self.b.commit("beta offline")
        # criss-cross: each merges the other's pre-merge history, then they exchange again
        self.exchange()
        self.a.bundle_to(self.b, "a2")
        for clone in (self.a, self.b):
            view = self.show(clone, self.first)
            self.assertEqual(sorted(o["value"] for o in view["conflicts"]["state"]), ["blocked", "done"])
            self.assertNotIn("owner", view["conflicts"])  # equal concurrent values agree
            self.assertEqual(view["fields"]["owner"], "same")
            self.assertEqual(view["state"], "conflict")
            self.assertEqual(clone.tool("check").returncode, 0)
        self.assertEqual(self.listing(self.a), self.listing(self.b))
        self.assertEqual(self.show(self.a, self.first)["comments"], self.show(self.b, self.first)["comments"])
        state_a, state_b = self.a.tool("state").stdout, self.b.tool("state").stdout
        self.assertEqual(state_a, state_b)
        self.assertIn("Conflicts to resolve", state_a)
        # a later edit that saw both heads settles the conflict everywhere
        self.a.tool("set", self.first, "state", "done")
        self.a.commit("settle")
        self.a.bundle_to(self.b, "a3")
        for clone in (self.a, self.b):
            view = self.show(clone, self.first)
            self.assertEqual(view["conflicts"], {})
            self.assertEqual(view["state"], "done")
        self.assertEqual(self.a.tool("state").stdout, self.b.tool("state").stdout)

    def test_concurrent_settlements_conflict_again(self):
        self.a.tool("set", self.second, "state", "x")
        self.a.commit("a")
        self.b.tool("set", self.second, "state", "y")
        self.b.commit("b")
        self.exchange()
        self.a.tool("set", self.second, "state", "x")
        self.a.commit("a settles")
        self.b.tool("set", self.second, "state", "y")
        self.b.commit("b settles")
        self.exchange()
        for clone in (self.a, self.b):
            self.assertIn("state", self.show(clone, self.second)["conflicts"])

    def test_record_is_append_only_and_tamper_evident(self):
        events = sorted((self.a.path / "record" / "items" / self.first).iterdir())
        events[-1].unlink()
        result = self.a.tool("check", "--base", "HEAD", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("append-only", result.stderr)
        self.a.git("checkout", "--", ".")
        victim = events[0]
        victim.write_bytes(victim.read_bytes().replace(b'"actor":"', b'"actor":"forged-'))
        self.assertEqual(self.a.tool("check", check=False).returncode, 1)

    def test_duplicate_create_is_rejected(self):
        duplicate = self.a.tool("new", "Same id", "--item-id", self.first, check=False)
        self.assertEqual(duplicate.returncode, 2)
        # two clones that import the same id offline meet as an invalid record
        other = self.tmp / "dup"
        other.mkdir()
        subprocess.run([sys.executable, "-I", str(TOOL), "--root", str(other / "record"), "init", "--prefix", "wr",
                        "--name", "x"], check=True, capture_output=True)
        subprocess.run([sys.executable, "-I", str(TOOL), "--root", str(other / "record"), "--actor", "z", "new",
                        "Other create", "--item-id", self.first], check=True, capture_output=True)
        source = other / "record" / "items" / self.first
        for event in source.iterdir():
            shutil.copy(event, self.a.path / "record" / "items" / self.first / event.name)
        result = self.a.tool("check", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("create events", result.stderr)

    def test_ref_resolves_alias_and_reports_closed_items(self):
        alias = "wr-" + self.first.replace("-", "")[:8]
        self.assertEqual(json.loads(self.a.tool("ref", alias).stdout)["item"], self.first)
        self.a.tool("set", self.first, "state", "done")
        self.assertEqual(self.a.tool("ref", alias, check=False).returncode, 3)
        self.assertEqual(self.a.tool("ref", "wr-ffffffff", check=False).returncode, 2)

    def test_state_check_detects_hand_edits(self):
        self.a.tool("state", "--write")
        self.assertEqual(self.a.tool("state", "--check").returncode, 0)
        state = self.a.path / "STATE.md"
        state.write_text(state.read_text() + "hand edit\n")
        self.assertEqual(self.a.tool("state", "--check", check=False).returncode, 1)


if __name__ == "__main__":
    unittest.main()
