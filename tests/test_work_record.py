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
        self.a.tool("set", self.second, "state", "blocked")
        self.a.commit("a")
        self.b.tool("set", self.second, "state", "in-progress")
        self.b.commit("b")
        self.exchange()
        self.a.tool("set", self.second, "state", "blocked")
        self.a.commit("a settles")
        self.b.tool("set", self.second, "state", "in-progress")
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

    def test_state_is_a_fixed_set_of_protocol_tokens(self):
        for value in ("someday", "conflict", "Conflict"):
            result = self.a.tool("set", self.first, "state", value, check=False)
            self.assertEqual(result.returncode, 64, value)
        self.assertEqual(self.a.tool("new", "Bad", "--state", "later", check=False).returncode, 64)
        self.assertEqual(self.a.tool("new", "Bad", "--state", "conflict", check=False).returncode, 64)
        self.a.tool("set", self.first, "state", " In-Progress ")
        self.assertEqual(self.show(self.a, self.first)["state"], "in-progress")
        # a well-formed event whose state is not a token is invalid, wherever it came from
        sys.path.insert(0, str(TOOL.parent))
        try:
            import work_record
        finally:
            sys.path.pop(0)
        heads = self.show(self.a, self.first)["heads"]
        event = {"schema": "work-record/event/v1", "item": self.first, "kind": "set", "actor": "peer",
                 "at": "2026-01-01T00:00:00Z", "parents": heads, "origins": [], "field": "state", "value": "later"}
        raw = work_record.canonical(event)
        (self.a.path / "record" / "items" / self.first / (work_record.event_id(raw) + ".json")).write_bytes(raw)
        result = self.a.tool("check", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("state must be one of", result.stderr)
        self.assertEqual(self.a.tool("ref", self.first, check=False).returncode, 5)
        self.assertEqual(self.a.tool("ref", self.second, check=False).returncode, 0)

    def test_non_ascii_project_path_checks_cleanly(self):
        repo = Clone(self.tmp / "nonascii", "gamma")
        repo.path.mkdir()
        repo.git("init", "-q")
        root = repo.path / "diseño" / "record"
        subprocess.run([sys.executable, "-I", str(TOOL), "--root", str(root), "init", "--prefix", "ds",
                        "--name", "diseño"], check=True, capture_output=True)
        run = lambda *args, check=True: subprocess.run(
            [sys.executable, "-I", str(TOOL), "--root", str(root), "--actor", "gamma", *args],
            capture_output=True, text=True, cwd=repo.path, check=check, env={**os.environ, **ENV})
        item = run("new", "Plano").stdout.split()[1]
        run("comment", item, "nota")
        repo.commit("record")
        result = run("check", "--base", "HEAD", check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        victim = next(p for p in (root / "items" / item).iterdir() if b'"kind":"comment"' in p.read_bytes())
        victim.unlink()
        result = run("check", "--base", "HEAD", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("append-only", result.stderr)
        self.assertIn("diseño", result.stderr)

    def test_invalid_event_file_can_be_removed_as_repair(self):
        bad = self.a.path / "record" / "items" / self.first / ("0" * 32 + ".json")
        bad.write_text("{}")
        self.a.commit("a peer's invalid file")
        self.assertEqual(self.a.tool("check", check=False).returncode, 1)
        self.a.git("rm", "-q", str(bad))
        self.a.commit("remove the invalid file")
        result = self.a.tool("check", "--base", "HEAD~1", "--base", "HEAD", check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_stray_entries_are_errors_not_crashes(self):
        items = self.a.path / "record" / "items"
        (items / "00000000-0000-4000-8000-000000000001").write_text("not a directory")
        (items / self.first / ("1" * 32 + ".json")).mkdir()
        result = self.a.tool("check", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("not an item directory", result.stderr)
        self.assertIn("not an event file", result.stderr)
        self.assertEqual(self.a.tool("ref", self.second, check=False).returncode, 0)
        self.assertEqual(self.a.tool("ref", self.first, check=False).returncode, 5)

    def test_post_merge_hook_reports_recovery(self):
        hook = Path(self.a.tool("install-hook").stdout.strip())
        self.assertNotIn("exec ", hook.read_text())
        victim = next(p for p in (self.b.path / "record" / "items" / self.first).iterdir()
                      if b'"kind":"comment"' in p.read_bytes())
        self.b.git("rm", "-q", str(victim))
        self.b.commit("drop a comment")
        bundle = self.tmp / "drop.bundle"
        self.b.git("bundle", "create", str(bundle), "main")
        self.a.git("fetch", "-q", str(bundle), "main:refs/peer/drop")
        merged = self.a.git("merge", "--no-edit", "refs/peer/drop", check=False)
        self.assertIn("work record check failed after merge", merged.stderr)
        hook.write_text(hook.read_text().replace(str(TOOL), str(self.tmp / "gone.py")))
        missing = subprocess.run(["sh", str(hook)], capture_output=True, text=True, cwd=self.a.path)
        self.assertEqual(missing.returncode, 1)
        self.assertIn("not found", missing.stderr)

    def test_peer_deletion_is_caught_after_a_real_merge(self):
        victim = next(p for p in (self.b.path / "record" / "items" / self.first).iterdir()
                      if b'"kind":"comment"' in p.read_bytes())
        self.b.git("rm", "-q", str(victim))
        self.b.commit("drop a comment")
        self.assertEqual(self.a.tool("check").returncode, 0)
        self.b.bundle_to(self.a, "b-drop")
        result = self.a.tool("check", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("append-only", result.stderr)

    def test_ref_exit_codes_tell_gates_why(self):
        self.a.tool("set", self.second, "state", "blocked")
        self.a.commit("a")
        self.b.tool("set", self.second, "state", "in-progress")
        self.b.commit("b")
        self.b.bundle_to(self.a, "b")
        self.assertEqual(self.a.tool("ref", self.second, check=False).returncode, 4)
        self.assertEqual(self.a.tool("ref", "not-a-ref", check=False).returncode, 2)
        (self.a.path / "record" / "items" / self.first / ("0" * 32 + ".json")).write_text("{}")
        self.assertEqual(self.a.tool("ref", self.first, check=False).returncode, 5)
        # an invalid event in one item does not block gates on another; it is reported
        other = self.a.tool("ref", self.second, check=False)
        self.assertEqual(other.returncode, 4)
        self.assertIn("validation errors elsewhere", other.stderr)
        missing = subprocess.run([sys.executable, "-I", str(TOOL), "ref", "wr-12345678", "--root",
                                  str(self.tmp / "nowhere")], capture_output=True)
        self.assertEqual(missing.returncode, 5)

    def test_tombstone_withdraws_comments_only(self):
        comment = self.a.tool("comment", self.first, "to withdraw").stdout.strip()
        setting = self.a.tool("set", self.first, "owner", "bob").stdout.strip()
        self.assertEqual(self.a.tool("tombstone", self.first, setting, check=False).returncode, 2)
        self.a.tool("tombstone", self.first, comment)
        texts = [c["text"] for c in self.show(self.a, self.first)["comments"]]
        self.assertIn("[withdrawn]", texts)
        self.assertNotIn("to withdraw", texts)

    def test_canonical_form_is_pinned_and_locale_independent(self):
        sys.path.insert(0, str(TOOL.parent))
        try:
            import work_record
        finally:
            sys.path.pop(0)
        event = {"schema": "work-record/event/v1", "item": "00000000-0000-4000-8000-000000000000", "kind": "create",
                 "actor": "a", "at": "2026-01-01T00:00:00Z", "parents": [], "origins": ["o2", "o1"],
                 "fields": {"title": "Café ñ"}}
        raw = work_record.canonical(event)
        self.assertEqual(raw, '{"actor":"a","at":"2026-01-01T00:00:00Z","fields":{"title":"Café ñ"},'
                              '"item":"00000000-0000-4000-8000-000000000000","kind":"create","origins":["o1","o2"],'
                              '"parents":[],"schema":"work-record/event/v1"}'.encode("utf-8"))
        self.assertEqual(work_record.event_id(raw), __import__("hashlib").sha256(raw).hexdigest()[:32])
        self.a.tool("new", "Mañana → listo")
        env = {**os.environ, **ENV, "LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONIOENCODING": "ascii"}
        result = subprocess.run([sys.executable, "-I", str(TOOL), "state", "--root", str(self.a.path / "record")],
                                capture_output=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Mañana".encode("utf-8"), result.stdout)

    def test_plan_line_endings_do_not_change_state(self):
        plan = self.a.path / "PLAN.md"
        before = self.a.tool("state").stdout
        plan.write_bytes(plan.read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(self.a.tool("state").stdout, before)

    def test_options_after_subcommand_and_case_insensitive_refs(self):
        alias = "WR-" + self.first.replace("-", "")[:8].upper()
        result = subprocess.run([sys.executable, "-I", str(TOOL), "set", alias, "state", "Done",
                                 "--root", str(self.a.path / "record"), "--actor", "late"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.a.tool("ref", alias, check=False).returncode, 3)
        self.assertEqual(self.a.tool("ref", check=False).returncode, 64)
        dashed = self.a.tool("new", "--", "-starts with a dash")
        self.assertTrue(dashed.stdout.startswith("wr-"))


class AgreementWorkflowTests(unittest.TestCase):
    """Agreement -> record item in one call; commits cite it only where it matters."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.goals = Clone(self.tmp / "goals", "founder")
        self.goals.path.mkdir()
        self.goals.git("init", "-q")
        subprocess.run([sys.executable, "-I", str(TOOL), "--root", str(self.goals.path / "record"), "init",
                        "--prefix", "wr", "--name", "workflow"], check=True, capture_output=True)
        self.goals.tool("state", "--write")
        self.goals.commit("record")
        self.code = Clone(self.tmp / "code", "dev")
        self.code.path.mkdir()
        self.code.git("init", "-q")
        (self.code.path / "src").mkdir()
        (self.code.path / "src" / "gate.rs").write_text("one\n")
        (self.code.path / "README").write_text("readme\n")
        self.code.commit("base")
        self.base = self.code.git("rev-parse", "HEAD").stdout.strip()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def refs(self, *args, stdin=None):
        return subprocess.run([sys.executable, "-I", str(TOOL), "--root", str(self.goals.path / "record"),
                               "--actor", "dev", "refs", "--repo", str(self.code.path), *args],
                              capture_output=True, text=True, input=stdin, env={**os.environ, **ENV})

    def change(self, path, message):
        target = self.code.path / path
        target.write_text(target.read_text() + "more\n")
        self.code.commit(message)
        return self.code.git("rev-parse", "HEAD").stdout.strip()

    def test_new_commit_records_the_agreement_in_one_call(self):
        out = self.goals.tool("new", "Show open agreements", "--origin", "1a2b3c4d", "--commit").stdout.split("\n")
        alias, item = out[0].split()
        self.assertTrue(out[1].startswith("commit "), out)
        self.assertEqual(self.goals.git("status", "--porcelain").stdout, "")
        self.assertIn(alias, self.goals.git("log", "-1", "--format=%s").stdout)
        self.assertIn(alias, (self.goals.path / "STATE.md").read_text())
        self.assertEqual(self.goals.tool("state", "--check").returncode, 0)
        self.assertEqual(json.loads(self.goals.tool("ref", alias).stdout)["item"], item)

    def test_new_commit_leaves_unrelated_staged_changes_alone(self):
        (self.goals.path / "notes.txt").write_text("draft\n")
        self.goals.git("add", "notes.txt")
        self.goals.tool("new", "Agreed work", "--commit")
        self.assertIn("A  notes.txt", self.goals.git("status", "--porcelain").stdout)

    def test_ordinary_work_needs_no_reference(self):
        self.goals.tool("new", "Unscoped agreement")
        self.change("README", "Tidy the readme")
        self.assertEqual(self.refs(f"{self.base}..HEAD").returncode, 0)

    def test_files_of_an_agreed_item_need_its_record_trailer(self):
        alias = self.goals.tool("new", "Gate work", "--field", "paths=src/*.rs").stdout.split()[0]
        self.change("README", "Unrelated")
        self.assertEqual(self.refs(f"{self.base}..HEAD").returncode, 0)
        self.change("src/gate.rs", "Touch the gate")
        refused = self.refs(f"{self.base}..HEAD")
        self.assertEqual(refused.returncode, 1)
        self.assertIn(f"Record: {alias}", refused.stderr)
        self.code.git("commit", "-q", "--amend", "-m", f"Touch the gate\n\nRecord: {alias}")
        self.assertEqual(self.refs(f"{self.base}..HEAD").returncode, 0, self.refs(f"{self.base}..HEAD").stderr)
        self.goals.tool("set", alias, "state", "done")
        self.code.git("commit", "-q", "--amend", "-m", "Touch the gate")
        self.assertEqual(self.refs(f"{self.base}..HEAD").returncode, 0)  # closed items cover nothing

    def test_cited_references_must_exist_and_older_trailers_count(self):
        alias = self.goals.tool("new", "Gate work", "--field", "paths=src/").stdout.split()[0]
        self.change("src/gate.rs", f"Gate\n\nWork-Item: {alias}")
        self.assertEqual(self.refs(f"{self.base}..HEAD").returncode, 0)
        self.change("README", "Readme\n\nRecord: wr-deadbeef")
        unknown = self.refs("HEAD~1..HEAD")
        self.assertEqual(unknown.returncode, 1)
        self.assertIn("Unknown work item", unknown.stderr)
        self.change("README", "Other project\n\nRecord: zz-deadbeef")
        self.assertEqual(self.refs("HEAD~1..HEAD").returncode, 0)

    def test_pre_push_input_and_links(self):
        alias = self.goals.tool("new", "Gate work", "--field", "paths=src/gate.rs").stdout.split()[0]
        head = self.change("src/gate.rs", f"Gate\n\nRecord: {alias}")
        zero = "0" * 40
        line = f"refs/heads/main {head} refs/heads/main {self.base}\n"
        self.assertEqual(self.refs("--pre-push", "--link", "example/code", stdin=line).returncode, 0)
        self.assertEqual(self.refs("--pre-push", "--link", "example/code", stdin=line).returncode, 0)
        links = json.loads(self.goals.tool("show", alias).stdout)["links"]
        self.assertEqual(links, [{"repository": "example/code", "commit": head}])
        new_branch = f"refs/heads/topic {head} refs/heads/topic {zero}\n"
        self.assertEqual(self.refs("--pre-push", stdin=new_branch).returncode, 0)
        self.code.git("commit", "-q", "--amend", "-m", "Gate")
        amended = self.code.git("rev-parse", "HEAD").stdout.strip()
        forced = f"refs/heads/main {amended} refs/heads/main {'1' * 40}\n"
        self.assertEqual(self.refs("--pre-push", stdin=forced).returncode, 1)

    def test_missing_record_never_blocks_a_push(self):
        result = subprocess.run([sys.executable, "-I", str(TOOL), "--root", str(self.tmp / "absent"), "refs",
                                 "--repo", str(self.code.path), "--pre-push"], capture_output=True, text=True, input="")
        self.assertEqual(result.returncode, 0)
        self.assertIn("not checked", result.stderr)

    def test_install_pre_push_hook(self):
        self.goals.tool("install-hook", "--pre-push", str(self.code.path))
        hook = Path(self.code.git("rev-parse", "--git-path", "hooks").stdout.strip())
        hook = (hook if hook.is_absolute() else self.code.path / hook) / "pre-push"
        self.assertIn("refs --pre-push", hook.read_text())
        remote = self.tmp / "remote.git"
        self.code.git("init", "-q", "--bare", str(remote))
        self.code.git("remote", "add", "origin", str(remote))
        self.assertEqual(self.code.git("push", "-q", "origin", "HEAD:main", check=False).returncode, 0)
        alias = self.goals.tool("new", "Gate work", "--field", "paths=src/").stdout.split()[0]
        self.change("src/gate.rs", "Gate")
        self.assertNotEqual(self.code.git("push", "-q", "origin", "HEAD:main", check=False).returncode, 0)
        self.code.git("commit", "-q", "--amend", "-m", f"Gate\n\nRecord: {alias}")
        self.assertEqual(self.code.git("push", "-q", "origin", "HEAD:main", check=False).returncode, 0)


if __name__ == "__main__":
    unittest.main()
