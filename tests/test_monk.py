"""The monk's deterministic parts, with a stub in place of the model."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MONK = ROOT / "tools" / "monk.py"
REAL = "We are the tribe that remembered."


def run(tmp_path: Path, reply: dict, *argv: str, stdin: str = "") -> str:
    stub = tmp_path / "model"
    event = {"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps(reply)}}
    stub.write_text(
        "#!/bin/sh\n"
        'test "$1" = exec || exit 2\n'
        'ls -A "$CODEX_HOME" > "$(dirname "$0")/reader-home.txt"\n'
        "cat >/dev/null\ncat <<'EOF'\n" + json.dumps(event) + "\nEOF\n"
    )
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    env = {**os.environ, "MONK_STATE": str(tmp_path / "state"), "MONK_CODEX": str(stub),
           "MONK_HUMAN": "Ana", "MONK_CODEX_LOGIN": str(tmp_path / "login.json")}
    done = subprocess.run([sys.executable, str(MONK), *argv], input=stdin, env=env,
                          capture_output=True, text=True, check=True)
    return done.stdout


class MonkTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.tmp = Path(scratch.name)

    def test_only_verbatim_passages_reach_the_reading(self):
        reply = {"touches": "essence", "passages": [REAL, "The tribe values tidy docs."],
                 "pull": "Flattening names.",
                 "ask": [{"passage": 1, "question": "Keep the name?"},
                         {"passage": 2, "question": "Which licence?"}]}
        reading = json.loads(run(self.tmp, reply, "read", stdin="Rename the tribe."))
        self.assertTrue(reading["passages"] == [REAL])
        self.assertTrue(reading["ask"] == [{"passage": 1, "question": "Keep the name?"}])
        self.assertTrue(reading["dropped"] == {"passages": 1, "ask": 1})

    def test_a_reading_without_a_verified_passage_is_none(self):
        reply = {"touches": "essence", "passages": ["Invented line."], "pull": "x", "ask": []}
        reading = json.loads(run(self.tmp, reply, "read", stdin="Anything."))
        self.assertTrue(reading["touches"] == "none")
        self.assertTrue(run(self.tmp, {}, "block", stdin=json.dumps(reading)) == "")

    def test_a_question_keeps_its_passage_when_a_malformed_one_is_dropped(self):
        other = "/tribe # endpoint for the daimons and humans my identity is currently pairing / sharing resources with."
        reply = {"touches": "essence", "passages": [{"not": "text"}, REAL, other],
                 "ask": [{"passage": 1, "question": "Lost?"},
                         {"passage": 3, "question": "Keep /tribe?"}]}
        reading = json.loads(run(self.tmp, reply, "read", stdin="Rename the tribe."))
        self.assertTrue(reading["passages"] == [REAL, other])
        self.assertTrue(reading["ask"] == [{"passage": 2, "question": "Keep /tribe?"}])

    def test_check_refuses_empty_quotes(self):
        request = self.tmp / "request.txt"
        request.write_text("Rename the tribe.")
        reply = {"changed": [{"reply": "", "what": "x became y", "passage": REAL},
                             {"reply": "I renamed /tribe to peers.", "what": "x", "passage": " "}]}
        result = json.loads(run(self.tmp, reply, "check", "--request", str(request),
                                stdin="I renamed /tribe to peers."))
        self.assertTrue(result["changed"] == [] and result["dropped"] == 2)

    def test_the_reader_runs_from_a_home_that_holds_only_the_login(self):
        run(self.tmp, {"touches": "none"}, "read", stdin="Fix the timeout.")
        self.assertTrue((self.tmp / "reader-home.txt").read_text().split() == ["auth.json"])
        (self.tmp / "state" / "reader-home" / "AGENTS.md").write_text("Owner guidance.")
        with self.assertRaises(subprocess.CalledProcessError):
            run(self.tmp, {"touches": "none"}, "read", stdin="Fix the timeout.")

    def test_gateway_prelude_emits_only_verified_reading_without_retaining_it(self):
        proposal = {"touches": "essence", "passages": [REAL, "Invented line."]}
        prelude = run(self.tmp, proposal, "prelude", stdin="Rename the tribe.")
        self.assertIn(REAL, prelude)
        self.assertNotIn("Invented line.", prelude)
        self.assertFalse((self.tmp / "state" / "readings.jsonl").exists())
        self.assertEqual(run(self.tmp, {"touches": "none"}, "prelude", stdin="Work."), "")

    def test_form_block_asks_for_no_answer(self):
        reading = {"touches": "form", "passages": [REAL], "pull": "p",
                   "ask": [{"passage": 1, "question": "q"}]}
        text = run(self.tmp, {}, "block", stdin=json.dumps(reading))
        self.assertTrue("needs no answer" in text and "to answer:" not in text)

    def test_confirmed_case_answers_without_the_model(self):
        reply = {"touches": "essence", "passages": [REAL], "pull": "p", "ask": []}
        first = json.loads(run(self.tmp, reply, "read", stdin="Rename the tribe."))
        run(self.tmp, {}, "confirm", first["id"], "--by", "Ana")
        again = json.loads(run(self.tmp, {"touches": "none"}, "read", stdin="Rename  the tribe.\n"))
        self.assertTrue(again["source"] == "casebook" and again["confirmed_by"] == "Ana")
        self.assertTrue(again["passages"] == [REAL])

    def test_check_keeps_only_quotes_found_in_reply_and_foundation(self):
        request = self.tmp / "request.txt"
        request.write_text("Tidy the docs.")
        reply = {"changed": [
            {"reply": "I renamed /tribe to peers.", "what": "/tribe became peers", "passage": REAL},
            {"reply": "Never said.", "what": "x became y", "passage": REAL}]}
        result = json.loads(run(self.tmp, reply, "check", "--request", str(request),
                                stdin="Done. I renamed /tribe to peers."))
        self.assertTrue([item["reply"] for item in result["changed"]] == ["I renamed /tribe to peers."])
        self.assertTrue(result["dropped"] == 1)
        self.assertTrue("Ana" in run(self.tmp, {}, "note", stdin=json.dumps(result)))


if __name__ == "__main__":
    unittest.main()
