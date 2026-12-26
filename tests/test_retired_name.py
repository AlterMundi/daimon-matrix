"""The memory kit's former name does not come back to the code and the contracts."""

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "h" + "mk"
# Each file by its path, with why it keeps the name.
EXCEPTIONS = {
    "schemas/publication/v1/contracts.schema.json": "publication/v1, its own contract",
    "src/daimon_matrix/publication.py": "the same",
    "tools/generate_dm035_vectors.py": "the same",
    "tools/qualify.py": "the kit that publication/v1 pins",
    "src/daimon_matrix/owner_sync/native_reconcile.py": "lineage of past records",
    "tools/preserve_memory.py": "a source kind in archives already written",
    "src/daimon_matrix/hermes_body.py": "the text of a frozen body contract",
    "src/daimon_matrix/synthetic_sources.py": "a synthetic address in signed vectors",
    "tools/generate_dm074_profiles.py": "the text of a frozen profile",
    "tools/generate_dm081_vectors.py": "a synthetic address in signed vectors",
}


class RetiredNameTests(unittest.TestCase):
    def test_only_the_listed_files_have_it(self) -> None:
        if not (ROOT / ".git").exists():
            self.skipTest("not a Git checkout")
        found = subprocess.run(
            [
                "git",
                "grep",
                "-Iil",
                "--untracked",
                NAME,
                "--",
                "src",
                "tools",
                "schemas",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        self.assertEqual(set(found), set(EXCEPTIONS))


if __name__ == "__main__":
    unittest.main()
