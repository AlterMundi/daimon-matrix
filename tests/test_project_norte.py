"""Exercise the project map check against real, isolated Git repositories."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tools.check_project_norte import check_repositories, check_repository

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

    def repository(
        self, name: str, norte: str | None, files: dict[str, str] | None = None
    ) -> Path:
        directory = self.root / name
        directory.mkdir()
        _git(directory, "init", "-q", "-b", "main")
        (directory / "README.md").write_text("# Project\n")
        if norte is not None:
            (directory / "NORTE.md").write_text(norte, encoding="utf-8")
        for path, text in (files or {}).items():
            (directory / path).parent.mkdir(parents=True, exist_ok=True)
            (directory / path).write_text(text, encoding="utf-8")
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

    def assert_fails_naming(self, repository: Path, *names: str) -> None:
        result = self.run_check(repository)
        self.assertEqual(result.returncode, 1, result)
        failed = json.loads(result.stdout)["failed"][str(repository)]
        self.assertEqual(len(failed), len(names), failed)
        for reason, name in zip(failed, names, strict=True):
            self.assertIn(name, reason)

    def test_groups_missing_placeholder_and_complete_maps(self) -> None:
        missing = self.repository("missing", None)
        placeholder = self.repository(
            "placeholder", "# NORTE\n\nSTATUS: TO BE COMPLETED\n\n## Para qué es\n"
        )
        headings = self.repository("headings", "# NORTE\n\n## What it is for\n")
        pointer = self.repository(
            "pointer",
            "# NORTE\n\nSee [the roadmap](ROADMAP.md).\n",
            {"ROADMAP.md": "# Roadmap\n\nBuild the garden.\n"},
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
                "failed": {},
                "not_checked_here": {},
            },
        )

    def test_reads_the_selected_commit_and_not_uncommitted_or_nested_files(
        self,
    ) -> None:
        project = self.repository("project", None, {"docs/NORTE.md": "Elsewhere.\n"})
        (project / "NORTE.md").write_text("# NORTE\n\nBuild the garden.\n")
        self.assertTrue(check_repository(project).missing)
        with self.assertRaisesRegex(ValueError, "exact project Git root"):
            check_repository(project / "docs")
        self.commit(project)
        self.assertEqual(self.run_check(project).returncode, 0)
        self.assertTrue(check_repository(project, "HEAD~1").missing)

    def test_the_contract_placeholder_is_reported(self) -> None:
        contract = (ROOT / "docs/project-contract.md").read_text(encoding="utf-8")
        placeholder = contract.split("```markdown\n", 1)[1].split("```", 1)[0]
        project = self.repository("created", placeholder)
        self.assertTrue(check_repository(project).to_be_completed)

    def test_a_pointer_to_an_absent_file_fails_and_names_it(self) -> None:
        project = self.repository("project", "# NORTE\n\n[Roadmap](docs/ROADMAP.md)\n")
        self.assert_fails_naming(project, "docs/ROADMAP.md")

    def test_a_pointer_fails_at_a_commit_older_than_its_target(self) -> None:
        project = self.repository("project", "# NORTE\n\n[Roadmap](ROADMAP.md)\n")
        (project / "ROADMAP.md").write_text("# Roadmap\n\nBuild the garden.\n")
        self.commit(project)
        self.assertEqual(self.run_check(project).returncode, 0)
        self.assertEqual(self.run_check("--ref", "HEAD~1", project).returncode, 1)

    def test_a_byte_order_mark_does_not_hide_the_placeholder(self) -> None:
        project = self.repository(
            "project", "\ufeff# NORTE\n\nSTATUS: TO BE COMPLETED\n\n## What it is for\n"
        )
        result = self.run_check(project)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["to_be_completed"], [str(project)])

    def test_a_directory_named_norte_fails(self) -> None:
        project = self.repository("project", None, {"NORTE.md/README.md": "Text.\n"})
        self.assert_fails_naming(project, "NORTE.md, which is not a regular file")

    def test_symbolic_links_fail_as_the_map_and_as_a_target(self) -> None:
        outside = self.root / "outside.md"
        outside.write_text("# NORTE\n\nBuild the garden.\n")
        project = self.repository("project", None)
        os.symlink(outside, project / "NORTE.md")
        self.commit(project)
        self.assert_fails_naming(project, "NORTE.md, which is a symbolic link")
        target = self.repository("target", "# NORTE\n\n[Roadmap](ROADMAP.md)\n")
        os.symlink(outside, target / "ROADMAP.md")
        self.commit(target)
        self.assert_fails_naming(target, "ROADMAP.md, which is a symbolic link")

    def test_targets_that_cannot_be_part_of_the_guide_fail(self) -> None:
        project = self.repository(
            "project",
            "# NORTE\n\n[a](../other/NORTE.md) [b](large.md) [c](binary.md)\n"
            "[d][plan]\n\n[plan]: PLAN.md\n",
            {"large.md": "x" * (512 * 1024 + 1), "binary.md": "\0", "PLAN.md": "Plan."},
        )
        self.assert_fails_naming(
            project, "PLAN.md", "../other/NORTE.md", "large.md", "binary.md"
        )

    def test_the_links_of_a_governing_section_belong_to_the_guide(self) -> None:
        plan = (
            "# Plan\n\n[outside the section](gone.md)\n\n## The way\n\n"
            "[criteria](criteria.md) [notes](../notes)\n\n## After\n\n[x](gone.md)\n"
        )
        project = self.repository(
            "project",
            "# NORTE\n\n[Plan](docs/plan.md#the-way)\n",
            {"docs/plan.md": plan, "notes/one.md": "One.\n"},
        )
        self.assert_fails_naming(project, "docs/criteria.md")
        (project / "docs/criteria.md").write_text("# Criteria\n\nIt grows.\n")
        self.commit(project)
        self.assertEqual(self.run_check(project).returncode, 0)
        (project / "docs/plan.md").write_text(plan.replace("The way", "Another"))
        self.commit(project)
        self.assert_fails_naming(project, "docs/plan.md#the-way")

    def test_a_pointer_to_another_repository_is_checked_only_in_its_clone(
        self,
    ) -> None:
        url = "https://example.org/garden/map/blob/main/NORTE.md"
        project = self.repository("project", f"# NORTE\n\n[The map]({url})\n")
        unchecked = self.run_check(project)
        self.assertEqual(unchecked.returncode, 1)
        self.assertEqual(
            json.loads(unchecked.stdout)["not_checked_here"],
            {str(project): ["example.org/garden/map main/NORTE.md"]},
        )
        owner = self.repository("owner", "# NORTE\n\nSTATUS: TO BE COMPLETED\n")
        _git(owner, "remote", "add", "origin", "git@example.org:garden/other.git")
        still = json.loads(self.run_check("--clone", owner, project).stdout)
        self.assertIn(str(project), still["not_checked_here"])
        _git(owner, "remote", "set-url", "origin", "git@example.org:garden/map.git")
        pending = json.loads(self.run_check("--clone", owner, project).stdout)
        self.assertEqual(pending["to_be_completed"], [str(project)])
        (owner / "NORTE.md").write_text("# NORTE\n\nBuild the garden.\n")
        self.commit(owner)
        self.assertEqual(self.run_check("--clone", owner, project).returncode, 0)
        _git(owner, "rm", "-q", "NORTE.md")
        self.commit(owner)
        gone = json.loads(self.run_check("--clone", owner, project).stdout)
        self.assertIn("NORTE.md", gone["failed"][str(project)][0])

    def test_a_pointer_that_names_no_file_of_the_other_repository_fails(self) -> None:
        project = self.repository(
            "project", "# NORTE\n\nSee [it](https://example.org/garden/map).\n"
        )
        self.assert_fails_naming(project, "without naming the owning")

    def owner(self, norte: str, files: dict[str, str] | None = None) -> Path:
        owner = self.repository("owner", norte, files)
        _git(owner, "remote", "add", "origin", "https://example.org/garden/map.git")
        return owner

    def pointer(self, name: str, target: str) -> Path:
        url = f"https://example.org/garden/map/blob/{target}"
        return self.repository(name, f"# NORTE\n\n[The map]({url})\n")

    def report(self, *args: object) -> dict[str, Any]:
        result = self.run_check(*args)
        report: dict[str, Any] = json.loads(result.stdout)
        self.assertEqual(result.returncode, int(any(report.values())))
        return report

    def test_a_pointer_is_read_at_the_ref_it_names_and_not_at_the_checkout(
        self,
    ) -> None:
        owner = self.owner("# NORTE\n\nSTATUS: TO BE COMPLETED\n")
        _git(owner, "tag", "first")
        _git(owner, "checkout", "-q", "-b", "draft/map")
        (owner / "NORTE.md").write_text("# NORTE\n\nBuild the garden.\n")
        self.commit(owner)
        for ref, group in (
            ("main", "to_be_completed"),
            ("first", "to_be_completed"),
            ("draft/map", None),
            ("absent", "not_checked_here"),
            ("draft/map~1", "not_checked_here"),
            ("0" * 40, "not_checked_here"),
        ):
            with self.subTest(ref=ref):
                name = ref.replace("/", "-")
                project = self.pointer(name, f"{ref}/NORTE.md")
                report = self.report("--clone", owner, project)
                self.assertEqual(
                    [key for key in report if report[key]], [group] if group else []
                )
                if group == "not_checked_here":
                    self.assertIn("unverified", report[group][str(project)][0])

    def test_a_pointer_prefers_the_branch_fetched_from_the_origin(self) -> None:
        owner = self.owner("# NORTE\n\nSTATUS: TO BE COMPLETED\n")
        _git(owner, "update-ref", "refs/remotes/origin/main", "HEAD")
        (owner / "NORTE.md").write_text("# NORTE\n\nBuild the garden.\n")
        self.commit(owner)
        project = self.pointer("project", "main/NORTE.md")
        report = self.report("--clone", owner, project)
        self.assertEqual(report["to_be_completed"], [str(project)])

    def test_an_anchor_does_not_hide_the_status_of_the_map(self) -> None:
        for number, mark in enumerate(("", "\ufeff")):
            with self.subTest(mark=mark):
                owner = self.owner(f"{mark}# NORTE\n\nSTATUS: TO BE COMPLETED\n")
                named = self.pointer(f"named{number}", "main/NORTE.md#norte")
                absent = self.pointer(f"absent{number}", "main/NORTE.md#gone")
                report = self.report("--clone", owner, named, absent)
                self.assertEqual(report["to_be_completed"], [str(named), str(absent)])
                self.assertEqual(list(report["failed"]), [str(absent)])
                self.assertIn("NORTE.md#gone", report["failed"][str(absent)][0])
                owner.rename(self.root / f"used{number}")

    def test_the_status_of_a_local_document_is_checked(self) -> None:
        project = self.repository(
            "project",
            "# NORTE\n\n[Roadmap](ROADMAP.md#roadmap)\n",
            {"ROADMAP.md": "# Roadmap\n\nSTATUS: TO BE COMPLETED\n"},
        )
        self.assertEqual(self.report(project)["to_be_completed"], [str(project)])

    def test_the_files_of_a_directory_follow_the_rules_of_a_file(self) -> None:
        files = {"guide/plan.md": "x" * (512 * 1024 + 1)}
        project = self.repository("project", "# NORTE\n\n[Map](guide/)\n", files)
        self.assert_fails_naming(project, "guide/plan.md")
        (project / "guide/plan.md").write_text("Build the garden.\n")
        self.commit(project)
        self.assertEqual(self.run_check(project).returncode, 0)
        os.symlink("plan.md", project / "guide/link.md")
        self.commit(project)
        self.assert_fails_naming(project, "guide/link.md")
        owner = self.owner("# NORTE\n\nBuild the garden.\n", files)
        other = self.repository(
            "other",
            "# NORTE\n\n[Map](https://example.org/garden/map/tree/main/guide)\n",
        )
        failed = self.report("--clone", owner, other)["failed"][str(other)]
        self.assertIn("guide/plan.md", failed[0])

    def test_a_map_that_only_points_back_to_itself_fails(self) -> None:
        for number, body in enumerate(
            ("[Map](NORTE.md)", "[Map](./NORTE.md#norte)", "## Way\n\n[Map](NORTE.md)")
        ):
            with self.subTest(body=body):
                project = self.repository(f"self{number}", f"# NORTE\n\n{body}\n")
                self.assert_fails_naming(project, "only points back to itself")
        written = self.repository(
            "written", "# NORTE\n\n[Way](NORTE.md#way)\n\n## Way\n\nBuild it.\n"
        )
        self.assertEqual(self.run_check(written).returncode, 0)
        project = self.pointer("project", "main/NORTE.md")
        _git(project, "remote", "add", "origin", "https://example.org/garden/door.git")
        owner = self.owner(
            "# NORTE\n\n[Map](https://example.org/garden/door/blob/main/NORTE.md)\n"
        )
        failed = self.report("--clone", owner, project)["failed"][str(project)]
        self.assertIn("only points back to itself", failed[0])

    def test_an_anchor_of_an_inner_link_selects_nothing(self) -> None:
        project = self.repository(
            "project",
            "# NORTE\n\n[Plan](plan.md#way)\n",
            {
                "plan.md": "## Way\n\n[criteria](criteria.md#gone)\n",
                "criteria.md": "# Criteria\n\n[not followed](absent.md)\n",
            },
        )
        self.assertEqual(self.run_check(project).returncode, 0)

    def test_command_exit_status_separates_pending_maps_from_unreadable_ones(
        self,
    ) -> None:
        present = self.repository("present", "# NORTE\n\nBuild the garden.\n")
        missing = self.repository("missing", None)
        self.assertEqual(self.run_check(str(present)).returncode, 0)
        pending = self.run_check(str(present), str(missing))
        self.assertEqual(pending.returncode, 1)
        self.assertEqual(json.loads(pending.stdout)["missing"], [str(missing)])
        unborn = self.root / "unborn"
        unborn.mkdir()
        _git(unborn, "init", "-q")
        for unreadable in (unborn, self.root / "absent"):
            self.assertEqual(self.run_check(str(unreadable)).returncode, 2)


if __name__ == "__main__":
    unittest.main()
