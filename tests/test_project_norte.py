"""Exercise the project map inventory against real, isolated Git repositories."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.check_project_norte import check_repositories, map_state, norte_state

ROOT = Path(__file__).resolve().parents[1]
WRITTEN = "# NORTE\n\n## Where it goes, in order\n\nBuild the garden first.\n"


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


class MapStateTest(unittest.TestCase):
    def assert_state(self, state: str, *bodies: str) -> None:
        for body in bodies:
            with self.subTest(body=body):
                self.assertEqual(map_state(f"# NORTE\n\n{body}\n"), state)

    def test_a_section_with_its_own_text_is_written(self) -> None:
        self.assert_state(
            "written",
            "## Way\n\nBuild the garden.",
            "## Hacia dónde va\n\n1. **Primero** la huerta, después el resto.",
            "[Plan](PLAN.md)\n\n## Way\n\nBuild the garden.",
            "## Sources\n\n- [Plan](PLAN.md)\n\n## Way\n\n1. Build the garden.",
            "## Way\n\n### First\n\nBuild the garden.\n\n### Then\n\n[Plan](PLAN.md)",
        )

    def test_links_without_a_section_of_own_text_are_a_pointer(self) -> None:
        self.assert_state(
            "pointer",
            "[Map](ROADMAP.md)",
            "[Map](#norte)",
            "[Map](NORTE.md#norte)",
            "[Map](guide/)",
            "[Map](https://example.org/garden/map/blob/draft/map/NORTE.md)",
            "This project's direction lives in:\n\n- [Roadmap](ROADMAP.md)\n\n"
            "This file only points there and adds no direction of its own.",
            "## Way\n\nThe direction of the garden is in:\n\n- [Roadmap](ROADMAP.md)",
            "## Way\n\nThe direction is here:\n\n### List\n\n- [Roadmap](ROADMAP.md)",
            "## Way\n\nSee [the\nroadmap](ROADMAP.md) before you plan.",
            "## Way\n\nSee [the roadmap][way] first.\n\n## Links\n\n[way]: ROADMAP.md",
            "## Way\n\nRead docs/ROADMAP.md before you plan.",
            "## Way\n\nRead <a href='roadmap'>the whole roadmap</a> first.",
            "## Way\n\nRead https://example.org/roadmap before you plan.",
            "## Way\n\nwww.example.org",
            "## Way\n\nRead www.example.org before you plan.",
            "## Way\n\nRead docs/roadmap before you plan.",
            "## Way\n\n&nbsp; &nbsp; &nbsp;",
            "## Way\n\n- /plan\n- /goals\n- /roadmap",
            "## Way\n\n> ~~~\n> echo hello world\n> ~~~",
            "## Way\n\n- ~~~\n  # one\n  echo hello world\n  # two\n  ~~~",
            "## Way\n\n| Build | the | garden |",
            "## Way\n\nRun this command:\n\n```\n# one\ncat the whole plan\n```",
            "## [The roadmap](ROADMAP.md)\n\nRead it before you plan.",
        )

    def test_a_map_nobody_wrote_is_to_be_completed(self) -> None:
        self.assert_state(
            "to_be_completed",
            "",
            "## What it is for\n\n## Who decides",
            "What it is for\n---\n\nWho decides it all\n---",
            "## Way\n\nWhat it is for\n---",
            "## What it is for\n\nTBD\n\n## Who decides\n\n- ...",
            "## What it is for\n\n<!-- Write here what it is for. -->",
            "## Way\n\n    echo hello world",
            "## Way\n\n\techo hello world",
            "## Way\n\n1.\n2.\n3.",
            "## Way\n\n- \n- \n- ",
            "## Way\n\n2026 12 23",
            "## Way\n\n> Build the garden.",
            "## Way\n\n$ make the garden",
            "## Way\n\n-     echo hello world",
            "## Way\n\n1.     echo hello world",
            "## Way\n\nplan/ goals/ roadmap/",
            "## Way\n\n#plan #goals #roadmap",
            "## Way\n\n{% include the map %}",
            "Only a line under the title.",
            "STATUS: TO BE COMPLETED\n\n## Way\n\nBuild the garden.",
            "**STATUS: TO BE COMPLETED**\n\n[Roadmap](ROADMAP.md)",
            "## Way\n\nBuild the garden.\n\nSTATUS: TO BE COMPLETED",
        )

    def test_the_contract_placeholder_is_to_be_completed(self) -> None:
        contract = (ROOT / "docs/project-contract.md").read_text(encoding="utf-8")
        placeholder = contract.split("```markdown\n", 1)[1].split("```", 1)[0]
        self.assertEqual(map_state(placeholder), "to_be_completed")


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
        self.commit(directory)
        return directory

    def commit(self, directory: Path) -> None:
        _git(directory, "add", "-A")
        _git(directory, "commit", "-qm", "Revision")

    def run_check(self, *args: object) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools/check_project_norte.py"),
                *map(str, args),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def test_only_written_maps_pass(self) -> None:
        maps = {
            "missing": None,
            "to_be_completed": "\ufeffSTATUS: TO BE COMPLETED\r\n",
            "pointer": "# NORTE\n\n[Roadmap](ROADMAP.md)\n",
            "written": f"\ufeff{WRITTEN}",
        }
        repositories = {state: self.repository(state, maps[state]) for state in maps}
        for state, repository in repositories.items():
            with self.subTest(state=state):
                result = self.run_check(repository)
                self.assertEqual(result.returncode, int(state != "written"))
                self.assertEqual(json.loads(result.stdout)[state], [str(repository)])
        self.assertEqual(
            check_repositories(list(repositories.values())),
            {state: [str(path)] for state, path in repositories.items()},
        )

    def test_reads_only_the_root_file_of_the_selected_commit(self) -> None:
        project = self.repository("project", None)
        (project / "docs").mkdir()
        (project / "docs/NORTE.md").write_text(WRITTEN)
        self.commit(project)
        (project / "NORTE.md").write_text(WRITTEN)
        self.assertEqual(norte_state(project), "missing")
        with self.assertRaisesRegex(ValueError, "exact project Git root"):
            norte_state(project / "docs")
        self.commit(project)
        self.assertEqual(norte_state(project), "written")
        self.assertEqual(norte_state(project, "HEAD~1"), "missing")

    def test_a_directory_or_a_symbolic_link_is_not_a_map(self) -> None:
        directory = self.repository("directory", None)
        (directory / "NORTE.md").mkdir()
        (directory / "NORTE.md/README.md").write_text(WRITTEN)
        self.commit(directory)
        self.assertEqual(norte_state(directory), "missing")
        link = self.repository("link", None)
        (link / "MAP.md").write_text(WRITTEN)
        os.symlink("MAP.md", link / "NORTE.md")
        self.commit(link)
        self.assertEqual(norte_state(link), "missing")

    def test_a_repository_that_cannot_be_read_is_an_error(self) -> None:
        unborn = self.root / "unborn"
        unborn.mkdir()
        _git(unborn, "init", "-q")
        for unreadable in (unborn, self.root / "absent"):
            self.assertEqual(self.run_check(unreadable).returncode, 2)


if __name__ == "__main__":
    unittest.main()
