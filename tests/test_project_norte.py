"""Exercise the project map check against real, isolated Git repositories."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.check_project_norte import check_repositories, norte_state

ROOT = Path(__file__).resolve().parents[1]


def _git(directory: Path, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-C",
            str(directory),
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        capture_output=True,
        timeout=10,
        check=True,
    )


class ProjectNorteTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def repository(self, name: str, norte: str | None) -> Path:
        directory = self.root / name
        directory.mkdir()
        _git(directory, "init", "-q")
        (directory / "README.md").write_text("# Project\n")
        if norte is not None:
            (directory / "NORTE.md").write_text(norte, encoding="utf-8")
        _git(directory, "add", "-A")
        _git(directory, "commit", "-qm", "First revision")
        return directory

    def test_groups_missing_placeholder_and_present_maps(self) -> None:
        missing = self.repository("missing", None)
        placeholder = self.repository(
            "placeholder", "# NORTE\n\nSTATUS: TO BE COMPLETED\n\n## Para qué es\n"
        )
        headings = self.repository("headings", "# NORTE\n\n## What it is for\n")
        pointer = self.repository(
            "pointer", "# NORTE\n\nSee [the roadmap](ROADMAP.md).\n"
        )
        mention = self.repository(
            "mention",
            "# NORTE\n\nBuild the garden.\n\nSTATUS: TO BE COMPLETED was removed.\n",
        )
        self.assertEqual(
            check_repositories([missing, placeholder, headings, pointer, mention]),
            {
                "missing": [str(missing)],
                "to_be_completed": [str(placeholder), str(headings)],
            },
        )

    def test_reads_the_selected_commit_and_not_uncommitted_or_nested_files(
        self,
    ) -> None:
        project = self.repository("project", None)
        (project / "docs").mkdir()
        (project / "docs/NORTE.md").write_text("# NORTE\n\nElsewhere.\n")
        _git(project, "add", "-A")
        _git(project, "commit", "-qm", "Nested map")
        (project / "NORTE.md").write_text("# NORTE\n\nBuild the garden.\n")
        self.assertEqual(norte_state(project), "missing")
        with self.assertRaisesRegex(ValueError, "exact project Git root"):
            norte_state(project / "docs")
        _git(project, "add", "-A")
        _git(project, "commit", "-qm", "Map")
        self.assertEqual(norte_state(project), "present")
        self.assertEqual(norte_state(project, "HEAD~1"), "missing")

    def test_the_contract_placeholder_is_reported(self) -> None:
        contract = (ROOT / "docs/project-contract.md").read_text(encoding="utf-8")
        placeholder = contract.split("```markdown\n", 1)[1].split("```", 1)[0]
        project = self.repository("created", placeholder)
        self.assertEqual(norte_state(project), "to_be_completed")

    def test_command_exit_status_separates_pending_maps_from_unreadable_ones(
        self,
    ) -> None:
        def run(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, str(ROOT / "tools/check_project_norte.py"), *args],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

        present = self.repository("present", "# NORTE\n\nBuild the garden.\n")
        missing = self.repository("missing", None)
        self.assertEqual(run(str(present)).returncode, 0)
        pending = run(str(present), str(missing))
        self.assertEqual(pending.returncode, 1)
        self.assertEqual(json.loads(pending.stdout)["missing"], [str(missing)])
        unborn = self.root / "unborn"
        unborn.mkdir()
        _git(unborn, "init", "-q")
        for unreadable in (unborn, self.root / "absent"):
            self.assertEqual(run(str(unreadable)).returncode, 2)


if __name__ == "__main__":
    unittest.main()
