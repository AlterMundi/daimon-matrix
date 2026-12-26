"""The status names the installed memory kit, or says that it does not know."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from daimon_matrix.memory_release import CURRENT, MAX_BYTES, installed_dmk_release

GOOD = {"schema": "dmk.release/v1", "tag": "v4.0.0", "commit": "a" * 40, "files": {}}


class MemoryReleaseTests(unittest.TestCase):
    def test_follows_the_current_link_at_each_read(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            self.assertIsNone(installed_dmk_release(home))
            current = (home / CURRENT).parent
            for tag in ("v3.24.0", "v4.0.0"):
                release = current.parent / tag
                release.mkdir(parents=True)
                (release / "RELEASE.json").write_text(json.dumps({**GOOD, "tag": tag}))
                current.unlink(missing_ok=True)
                current.symlink_to(tag)
                self.assertEqual(
                    installed_dmk_release(home), {"tag": tag, "commit": "a" * 40}
                )

    def test_anything_else_is_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            path = home / CURRENT
            path.parent.mkdir(parents=True)
            for raw in (
                b"",
                b"\xff",
                b"[]",
                b"{" + b" " * MAX_BYTES + b"}",
                *(
                    json.dumps({**GOOD, **change}).encode()
                    for change in (
                        {"schema": "other/v1"},
                        {"tag": "main"},
                        {"tag": "v4.0.0\n"},
                        {"tag": None},
                        {"commit": "abc"},
                        {"commit": 4},
                    )
                ),
            ):
                with self.subTest(raw=raw[:60]):
                    path.write_bytes(raw)
                    self.assertIsNone(installed_dmk_release(home))
            path.unlink()
            path.mkdir()
            self.assertIsNone(installed_dmk_release(home))


if __name__ == "__main__":
    unittest.main()
