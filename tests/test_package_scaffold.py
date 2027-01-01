#!/usr/bin/env python3
"""DM-020 package metadata and public-artifact boundary tests."""

from __future__ import annotations

import csv
import gzip
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path
from typing import Any

from tools.check_distribution import (
    DIST_INFO,
    SDIST_FILES,
    SDIST_NAME,
    SDIST_ROOT,
    SOURCE_DATE_EPOCH,
    WHEEL_FILES,
    WHEEL_NAME,
    PackageCheckError,
    _assert_source_parity,
    _record_digest,
    inspect_sdist,
    inspect_wheel,
    validate_member,
)
from tools.reproducible_build import BUILD_INPUTS, _build_once, _copy_clean_source
from tools.scan_secrets import SecretScanError, scan_archive, scan_path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/package/rejected/cases.json"


class PackageMetadataTests(unittest.TestCase):
    def setUp(self) -> None:
        with (ROOT / "pyproject.toml").open("rb") as stream:
            self.configuration: dict[str, Any] = tomllib.load(stream)

    def test_public_metadata_and_runtime_dependency_boundary(self) -> None:
        project = self.configuration["project"]
        self.assertEqual(project["name"], "daimon-matrix")
        self.assertEqual(project["version"], "0.1.0rc1")
        self.assertEqual(project["requires-python"], ">=3.11")
        self.assertEqual(
            project["dependencies"],
            ["cryptography==50.0.0", "mcp==2.0.0", "wasmtime==45.0.0"],
        )
        self.assertEqual(project["license"], "MIT")
        self.assertEqual(
            project["scripts"],
            {
                "daimon": "daimon_matrix.cli:main",
                "daimon-first-embodiment": (
                    "daimon_matrix.operator_first_embodiment:main"
                ),
                "daimon-genesis": "daimon_matrix.operator_genesis:main",
                "daimon-codex-body": "daimon_matrix.codex_body:main",
                "daimon-codex-mcp": (
                    "daimon_matrix.codex_matrix_binding:native_mcp_main"
                ),
                "daimon-communication-migration": (
                    "daimon_matrix.operator_communication_migration:main"
                ),
                "daimon-conformance": "daimon_matrix.conformance:main",
                "daimon-curator-worker": "daimon_matrix.curator_worker_process:main",
                "daimon-hermes-body": "daimon_matrix.hermes_body:main",
                "daimon-matrixd": "daimon_matrix.daemon:main",
                "daimon-mcp": "daimon_matrix.mcp_server:main",
                "daimon-owner-memory-sync": "daimon_matrix.owner_memory_sync:main",
                "daimon-rebirth": "daimon_matrix.operator_rebirth:main",
                "daimon-reviewer": "daimon_matrix.reviewer_cli:main",
                "daimon-synthetic-bootstrap": ("daimon_matrix.operator_bootstrap:main"),
                "daimon-synthetic-relationships": (
                    "daimon_matrix.synthetic_relationships:main"
                ),
                "daimon-synthetic-species": "daimon_matrix.synthetic_species:main",
                "daimon-synthetic-sources": "daimon_matrix.synthetic_sources:main",
            },
        )

    def test_supported_versions_and_backend_are_explicit(self) -> None:
        classifiers = set(self.configuration["project"]["classifiers"])
        for version in ("3.11", "3.12", "3.13", "3.14"):
            self.assertIn(f"Programming Language :: Python :: {version}", classifiers)
        self.assertEqual(
            self.configuration["build-system"]["requires"],
            ["hatchling==1.31.0"],
        )
        self.assertTrue(self.configuration["tool"]["hatch"]["build"]["reproducible"])

    def test_namespace_import_is_behavior_free_and_typed(self) -> None:
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(ROOT / "src")
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import daimon_matrix; "
                "assert daimon_matrix.__all__ == ['__version__']; "
                "assert daimon_matrix.__version__ == '0.1.0rc1'",
            ],
            cwd=ROOT,
            env=environment,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            (ROOT / "src/daimon_matrix/py.typed").read_bytes().strip(), b""
        )

    def test_tool_requirements_are_exact_and_not_runtime_metadata(self) -> None:
        self.assertEqual(
            [
                line
                for line in (ROOT / "requirements-build.txt")
                .read_text(encoding="utf-8")
                .splitlines()
                if line
            ],
            [
                "# DM-020 build frontend. The backend is exactly pinned "
                "in pyproject.toml.",
                "build==1.5.0",
            ],
        )
        development = {
            line
            for line in (ROOT / "requirements-dev.txt")
            .read_text(encoding="utf-8")
            .splitlines()
            if line
        }
        self.assertEqual(
            development,
            {
                "-r requirements-build.txt",
                "mcp==2.0.0",
                "mypy==2.3.0",
                "ruff==0.16.1",
            },
        )


class ArtifactBoundaryTests(unittest.TestCase):
    def test_closed_inventories_cover_actual_package_modules(self) -> None:
        # Discovery is an assertion only, never permission to ship arbitrary files.
        modules = {
            path.relative_to(ROOT).as_posix()
            for package in ("daimon_matrix", "daimon_core")
            for path in (ROOT / "src" / package).rglob("*.py")
        }
        self.assertEqual(len(modules), 108)
        self.assertIn("src/daimon_matrix/operator_runtime_upgrade.py", modules)
        self.assertTrue(
            {
                "src/daimon_matrix/codex_review.py",
                "src/daimon_matrix/execution_instruction.py",
                "src/daimon_matrix/execution_store.py",
                "src/daimon_matrix/hermes_review.py",
                "src/daimon_matrix/hermes_review_worker.py",
                "src/daimon_matrix/human_execution_frontend.py",
                "src/daimon_matrix/human_tribu.py",
                "src/daimon_matrix/human_tribu_process.py",
                "src/daimon_matrix/mandatory_echo.py",
                "src/daimon_matrix/native_egress.py",
                "src/daimon_matrix/neutral_binding.py",
                "src/daimon_matrix/operator_execution.py",
                "src/daimon_matrix/review_runner.py",
            }
            <= modules
        )
        for inventory in (
            {path.as_posix() for path in BUILD_INPUTS},
            set(SDIST_FILES),
            {f"src/{path}" for path in WHEEL_FILES},
        ):
            with self.subTest(inventory=sorted(inventory)):
                self.assertEqual(
                    {path for path in inventory if path.endswith(".py")}, modules
                )

    def test_real_artifacts_bind_all_package_bytes_to_source(self) -> None:
        modules = tuple(sorted(path for path in WHEEL_FILES if path.endswith(".py")))
        imports = sorted(
            {
                path.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
                for path in modules
                if f"{path.rsplit('/', 1)[0]}/__init__.py" in WHEEL_FILES
            }
        )
        with tempfile.TemporaryDirectory(prefix="dm020-artifact-") as directory:
            workspace = Path(directory)
            source = workspace / "snapshot"
            _copy_clean_source(ROOT, source)
            artifacts = _build_once(source, workspace)
            wheel = artifacts[WHEEL_NAME]
            sdist = artifacts[SDIST_NAME]
            inspect_wheel(wheel, source)
            inspect_sdist(sdist, source)
            scan_archive(wheel)
            scan_archive(sdist)
            # -I ignores checkout PYTHONPATH and the child runs outside the repo.
            probe = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    "import importlib, sys; sys.path.insert(0, sys.argv[1]); "
                    "names = sys.argv[2:]; "
                    "loaded = [importlib.import_module(n) "
                    "for n in names]; "
                    "assert all(m.__file__.startswith(sys.argv[1] + '/') "
                    "for m in loaded)",
                    str(wheel),
                    *imports,
                ],
                cwd=workspace,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(probe.returncode, 0, probe.stderr)
            with zipfile.ZipFile(wheel) as archive:
                wheel_members = [
                    (info, archive.read(info)) for info in archive.infolist()
                ]
            with tarfile.open(sdist, "r:gz") as archive:
                sdist_members = []
                for info in archive.getmembers():
                    stream = archive.extractfile(info) if info.isfile() else None
                    sdist_members.append((info, stream.read() if stream else b""))
            changed = workspace / "changed"
            changed.mkdir()
            for module in modules:
                with self.subTest(module=module, kind="wheel"):
                    member = module
                    payloads = {info.filename: data for info, data in wheel_members}
                    payloads[member] += b"\n# distribution drift probe\n"
                    record = f"{DIST_INFO}/RECORD"
                    rows = io.StringIO(newline="")
                    writer = csv.writer(rows, lineterminator="\n")
                    for name, data in payloads.items():
                        writer.writerow(
                            [name, "", ""]
                            if name == record
                            else [name, _record_digest(data), str(len(data))]
                        )
                    payloads[record] = rows.getvalue().encode()
                    mutated = changed / WHEEL_NAME
                    with zipfile.ZipFile(mutated, "w") as archive:
                        for wheel_info, _ in wheel_members:
                            archive.writestr(wheel_info, payloads[wheel_info.filename])
                    with self.assertRaisesRegex(
                        PackageCheckError, f"wheel source drift: {member}"
                    ):
                        inspect_wheel(mutated, source)
                with self.subTest(module=module, kind="sdist"):
                    member = f"src/{module}"
                    mutated = changed / SDIST_NAME
                    with (
                        mutated.open("wb") as raw,
                        gzip.GzipFile(
                            fileobj=raw, mode="wb", mtime=SOURCE_DATE_EPOCH
                        ) as compressed,
                        tarfile.open(fileobj=compressed, mode="w") as archive,
                    ):
                        for info, data in sdist_members:
                            if info.name == f"{SDIST_ROOT}/{member}":
                                data += b"\n# distribution drift probe\n"
                            info.size = len(data)
                            archive.addfile(
                                info, io.BytesIO(data) if info.isfile() else None
                            )
                    with self.assertRaisesRegex(
                        PackageCheckError, f"sdist source drift: {member}"
                    ):
                        inspect_sdist(mutated, source)

    def test_reproducible_build_inputs_match_sdist_sources(self) -> None:
        expected_sources = {
            Path(path)
            for path in SDIST_FILES
            if path.startswith(("src/daimon_matrix/", "src/daimon_core/"))
        }
        self.assertEqual(
            {
                path
                for path in BUILD_INPUTS
                if path.parts[:2] in {("src", "daimon_matrix"), ("src", "daimon_core")}
            },
            expected_sources,
        )

    def test_allowlists_are_frozen(self) -> None:
        self.assertEqual(
            SDIST_FILES,
            {
                ".gitignore",
                "LICENSE",
                "PKG-INFO",
                "README.md",
                "pyproject.toml",
                "src/daimon_core/__init__.py",
                "src/daimon_core/canonical.py",
                "src/daimon_core/identity.py",
                "src/daimon_core/ledger.py",
                "src/daimon_core/scopes.py",
                "src/daimon_core/sealed.py",
                "src/daimon_core/sync.py",
                "src/daimon_core/weave.py",
                "src/daimon_core/py.typed",
                "src/daimon_matrix/lineage/__init__.py",
                "src/daimon_matrix/lineage/sources.py",
                "src/daimon_matrix/lineage/species.py",
                "src/daimon_matrix/lineage/species_runner.py",
                "src/daimon_matrix/__init__.py",
                "src/daimon_matrix/agent_chat.py",
                "src/daimon_matrix/agent_chat_assets/hermes_plugin.py",
                "src/daimon_matrix/agent_chat_assets/SKILL.md",
                "src/daimon_matrix/neutral_skill_assets/daimon-chat/SKILL.md",
                "src/daimon_matrix/neutral_skill_assets/daimon-chat/agents/openai.yaml",
                "src/daimon_matrix/neutral_skill_assets/daimon-chat/agents/hermes.yaml",
                "src/daimon_matrix/authority_delivery.py",
                "src/daimon_matrix/authority_epochs.py",
                "src/daimon_matrix/birth.py",
                "src/daimon_matrix/canonical.py",
                "src/daimon_matrix/chat_host.py",
                "src/daimon_matrix/cli.py",
                "src/daimon_matrix/client.py",
                "src/daimon_matrix/cluster.py",
                "src/daimon_matrix/codex_body.py",
                "src/daimon_matrix/codex_matrix_binding.py",
                "src/daimon_matrix/cluster_owner_client.py",
                "src/daimon_matrix/codex_review.py",
                "src/daimon_matrix/collective_memory.py",
                "src/daimon_matrix/communication.py",
                "src/daimon_matrix/conformance.py",
                "src/daimon_matrix/curator.py",
                "src/daimon_matrix/curator_worker.py",
                "src/daimon_matrix/curator_worker_process.py",
                "src/daimon_matrix/daemon.py",
                "src/daimon_matrix/execution_instruction.py",
                "src/daimon_matrix/execution_store.py",
                "src/daimon_matrix/hermes_review.py",
                "src/daimon_matrix/hermes_review_worker.py",
                "src/daimon_matrix/human_execution_frontend.py",
                "src/daimon_matrix/human_tribu.py",
                "src/daimon_matrix/human_tribu_process.py",
                "src/daimon_matrix/identity.py",
                "src/daimon_matrix/human_review.py",
                "src/daimon_matrix/hermes_body.py",
                "src/daimon_matrix/keystore.py",
                "src/daimon_matrix/labels.py",
                "src/daimon_matrix/ledger.py",
                "src/daimon_matrix/local_api.py",
                "src/daimon_matrix/local_we.py",
                "src/daimon_matrix/mailbox.py",
                "src/daimon_matrix/mandatory_echo.py",
                "src/daimon_matrix/mcp_server.py",
                "src/daimon_matrix/messaging.py",
                "src/daimon_matrix/messaging_store.py",
                "src/daimon_matrix/messaging_config.py",
                "src/daimon_matrix/operator_communication_migration.py",
                "src/daimon_matrix/operator_messaging.py",
                "src/daimon_matrix/operator_runtime_upgrade.py",
                "src/daimon_matrix/telegram_mirror.py",
                "src/daimon_matrix/operator_bootstrap.py",
                "src/daimon_matrix/operator_capabilities.py",
                "src/daimon_matrix/operator_execution.py",
                "src/daimon_matrix/operator_genesis.py",
                "src/daimon_matrix/operator_first_embodiment.py",
                "src/daimon_matrix/operator_rebirth.py",
                "src/daimon_matrix/memory_policy.py",
                "src/daimon_matrix/memory_projection.py",
                "src/daimon_matrix/multihost.py",
                "src/daimon_matrix/native_egress.py",
                "src/daimon_matrix/neutral_binding.py",
                "src/daimon_matrix/owner_memory_sync.py",
                "src/daimon_matrix/owner_sync/__init__.py",
                "src/daimon_matrix/owner_sync/durable_rebuild_packet.py",
                "src/daimon_matrix/owner_sync/locked_projection_operation.py",
                "src/daimon_matrix/owner_sync/namespace_rebuild_operation.py",
                "src/daimon_matrix/owner_sync/native_reconcile.py",
                "src/daimon_matrix/owner_sync/pool_snapshot.py",
                "src/daimon_matrix/owner_sync/public_history_authority.py",
                "src/daimon_matrix/owner_sync/selected_projection_kernel.py",
                "src/daimon_matrix/peer_transport.py",
                "src/daimon_matrix/publication.py",
                "src/daimon_matrix/projections.py",
                "src/daimon_matrix/published_reading.py",
                "src/daimon_matrix/py.typed",
                "src/daimon_matrix/relationships.py",
                "src/daimon_matrix/relationship_store.py",
                "src/daimon_matrix/release_compatibility.py",
                "src/daimon_matrix/review_runner.py",
                "src/daimon_matrix/reviewer_cli.py",
                "src/daimon_matrix/runtime.py",
                "src/daimon_matrix/routes.py",
                "src/daimon_matrix/scopes.py",
                "src/daimon_matrix/sealed.py",
                "src/daimon_matrix/service.py",
                "src/daimon_matrix/species.py",
                "src/daimon_matrix/species_runner.py",
                "src/daimon_matrix/sources.py",
                "src/daimon_matrix/steward_passkey.py",
                "src/daimon_matrix/steward_recovery.py",
                "src/daimon_matrix/sync.py",
                "src/daimon_matrix/synthetic_birth.py",
                "src/daimon_matrix/synthetic_multihost.py",
                "src/daimon_matrix/synthetic_relationships.py",
                "src/daimon_matrix/synthetic_species.py",
                "src/daimon_matrix/synthetic_sources.py",
                "src/daimon_matrix/tribe_conversation.py",
                "src/daimon_matrix/tribe_membership.py",
                "src/daimon_matrix/we_messaging.py",
                "src/daimon_matrix/weave.py",
            },
        )
        self.assertEqual(
            WHEEL_FILES,
            {
                "daimon_core/__init__.py",
                "daimon_core/canonical.py",
                "daimon_core/identity.py",
                "daimon_core/ledger.py",
                "daimon_core/scopes.py",
                "daimon_core/sealed.py",
                "daimon_core/sync.py",
                "daimon_core/weave.py",
                "daimon_core/py.typed",
                "daimon_matrix/lineage/__init__.py",
                "daimon_matrix/lineage/sources.py",
                "daimon_matrix/lineage/species.py",
                "daimon_matrix/lineage/species_runner.py",
                "daimon_matrix/__init__.py",
                "daimon_matrix/agent_chat.py",
                "daimon_matrix/agent_chat_assets/hermes_plugin.py",
                "daimon_matrix/agent_chat_assets/SKILL.md",
                "daimon_matrix/neutral_skill_assets/daimon-chat/SKILL.md",
                "daimon_matrix/neutral_skill_assets/daimon-chat/agents/openai.yaml",
                "daimon_matrix/neutral_skill_assets/daimon-chat/agents/hermes.yaml",
                "daimon_matrix/authority_delivery.py",
                "daimon_matrix/authority_epochs.py",
                "daimon_matrix/birth.py",
                "daimon_matrix/canonical.py",
                "daimon_matrix/chat_host.py",
                "daimon_matrix/cli.py",
                "daimon_matrix/client.py",
                "daimon_matrix/cluster.py",
                "daimon_matrix/codex_body.py",
                "daimon_matrix/codex_matrix_binding.py",
                "daimon_matrix/cluster_owner_client.py",
                "daimon_matrix/codex_review.py",
                "daimon_matrix/collective_memory.py",
                "daimon_matrix/communication.py",
                "daimon_matrix/conformance.py",
                "daimon_matrix/curator.py",
                "daimon_matrix/curator_worker.py",
                "daimon_matrix/curator_worker_process.py",
                "daimon_matrix/daemon.py",
                "daimon_matrix/execution_instruction.py",
                "daimon_matrix/execution_store.py",
                "daimon_matrix/hermes_review.py",
                "daimon_matrix/hermes_review_worker.py",
                "daimon_matrix/human_execution_frontend.py",
                "daimon_matrix/human_tribu.py",
                "daimon_matrix/human_tribu_process.py",
                "daimon_matrix/identity.py",
                "daimon_matrix/human_review.py",
                "daimon_matrix/hermes_body.py",
                "daimon_matrix/keystore.py",
                "daimon_matrix/labels.py",
                "daimon_matrix/ledger.py",
                "daimon_matrix/local_api.py",
                "daimon_matrix/local_we.py",
                "daimon_matrix/mailbox.py",
                "daimon_matrix/mandatory_echo.py",
                "daimon_matrix/mcp_server.py",
                "daimon_matrix/messaging.py",
                "daimon_matrix/messaging_store.py",
                "daimon_matrix/messaging_config.py",
                "daimon_matrix/operator_communication_migration.py",
                "daimon_matrix/operator_messaging.py",
                "daimon_matrix/operator_runtime_upgrade.py",
                "daimon_matrix/telegram_mirror.py",
                "daimon_matrix/operator_bootstrap.py",
                "daimon_matrix/operator_capabilities.py",
                "daimon_matrix/operator_execution.py",
                "daimon_matrix/operator_genesis.py",
                "daimon_matrix/operator_first_embodiment.py",
                "daimon_matrix/operator_rebirth.py",
                "daimon_matrix/memory_policy.py",
                "daimon_matrix/memory_projection.py",
                "daimon_matrix/multihost.py",
                "daimon_matrix/native_egress.py",
                "daimon_matrix/neutral_binding.py",
                "daimon_matrix/owner_memory_sync.py",
                "daimon_matrix/owner_sync/__init__.py",
                "daimon_matrix/owner_sync/durable_rebuild_packet.py",
                "daimon_matrix/owner_sync/locked_projection_operation.py",
                "daimon_matrix/owner_sync/namespace_rebuild_operation.py",
                "daimon_matrix/owner_sync/native_reconcile.py",
                "daimon_matrix/owner_sync/pool_snapshot.py",
                "daimon_matrix/owner_sync/public_history_authority.py",
                "daimon_matrix/owner_sync/selected_projection_kernel.py",
                "daimon_matrix/peer_transport.py",
                "daimon_matrix/publication.py",
                "daimon_matrix/projections.py",
                "daimon_matrix/published_reading.py",
                "daimon_matrix/py.typed",
                "daimon_matrix/relationships.py",
                "daimon_matrix/relationship_store.py",
                "daimon_matrix/release_compatibility.py",
                "daimon_matrix/review_runner.py",
                "daimon_matrix/reviewer_cli.py",
                "daimon_matrix/runtime.py",
                "daimon_matrix/routes.py",
                "daimon_matrix/scopes.py",
                "daimon_matrix/sealed.py",
                "daimon_matrix/service.py",
                "daimon_matrix/species.py",
                "daimon_matrix/species_runner.py",
                "daimon_matrix/sources.py",
                "daimon_matrix/steward_passkey.py",
                "daimon_matrix/steward_recovery.py",
                "daimon_matrix/sync.py",
                "daimon_matrix/synthetic_birth.py",
                "daimon_matrix/synthetic_multihost.py",
                "daimon_matrix/synthetic_relationships.py",
                "daimon_matrix/synthetic_species.py",
                "daimon_matrix/synthetic_sources.py",
                "daimon_matrix/tribe_conversation.py",
                "daimon_matrix/tribe_membership.py",
                "daimon_matrix/we_messaging.py",
                "daimon_matrix/weave.py",
                "daimon_matrix-0.1.0rc1.dist-info/METADATA",
                "daimon_matrix-0.1.0rc1.dist-info/entry_points.txt",
                "daimon_matrix-0.1.0rc1.dist-info/RECORD",
                "daimon_matrix-0.1.0rc1.dist-info/WHEEL",
                "daimon_matrix-0.1.0rc1.dist-info/licenses/LICENSE",
            },
        )

    def test_every_named_rejection_case_is_enforced(self) -> None:
        fixture: dict[str, Any] = json.loads(FIXTURES.read_text(encoding="utf-8"))
        self.assertEqual(fixture["schema"], "dm-020-rejected-package-cases/v0")
        names: set[str] = set()
        for case in fixture["cases"]:
            with self.subTest(case=case["name"]):
                names.add(case["name"])
                data = "".join(case["parts"]).encode("utf-8")
                with self.assertRaises(PackageCheckError):
                    validate_member(case["member"], data)
        self.assertEqual(
            names,
            {
                "absolute-path",
                "cache",
                "credential",
                "egg-info",
                "experimental-module",
                "private-key",
                "sqlite",
                "traversal",
            },
        )

    def test_zip_symlink_is_rejected_without_extraction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dm020-test-") as directory:
            archive_path = Path(directory) / "adversarial.whl"
            info = zipfile.ZipInfo("daimon_matrix/link")
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            with zipfile.ZipFile(archive_path, mode="w") as archive:
                archive.writestr(info, "../../private")
            with self.assertRaises(SecretScanError):
                scan_archive(archive_path)

    def test_first_embodiment_distribution_bytes_are_source_bound(self) -> None:
        member = "daimon_matrix/operator_first_embodiment.py"
        relative = "src/daimon_matrix/operator_first_embodiment.py"
        _assert_source_parity(
            {member: (ROOT / relative).read_bytes()},
            ROOT,
            {member: relative},
            "wheel",
        )
        with self.assertRaisesRegex(
            PackageCheckError,
            "wheel source drift: daimon_matrix/operator_first_embodiment.py",
        ):
            _assert_source_parity(
                {member: b"mutated installed payload"},
                ROOT,
                {member: relative},
                "wheel",
            )

    def test_checkout_secret_scan_is_clean(self) -> None:
        excluded_roots: tuple[Path, ...] = ()
        configured = os.environ.get("COLLECTIVE_MEMORY_CONTRACT_ROOT")
        if configured is not None:
            collective_root = Path(configured).resolve()
            if ROOT in collective_root.parents:
                self.assertEqual(
                    collective_root, (ROOT / ".collective-memory-contract").resolve()
                )
                excluded_roots = (collective_root,)
        self.assertGreater(scan_path(ROOT, excluded_roots=excluded_roots), 0)


if __name__ == "__main__":
    unittest.main()
