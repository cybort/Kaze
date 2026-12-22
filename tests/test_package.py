"""Verify release packaging stages vocabulary notices for the local text-cipher crate."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import package  # noqa: E402


class PackageNotices(unittest.TestCase):
    def test_local_lexis_crate_vocab_notices_are_staged(self):
        metadata = json.loads(
            subprocess.check_output(
                ["cargo", "metadata", "--format-version", "1", "--locked"],
                cwd=ROOT,
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            notices = Path(tmp) / "THIRD-PARTY"
            notices.mkdir()
            index_path = notices / "DEPENDENCIES.txt"
            with index_path.open("w", encoding="utf-8") as index:
                package.collect_workspace_notices(metadata, notices, index, ROOT)
            crate = next(p for p in metadata["packages"] if p["name"] == "lexis-text-cipher")
            staged = notices / f"{crate['name']}-{crate['version']}"
            self.assertTrue((staged / "VOCAB-LICENSE.txt").is_file())
            self.assertTrue((staged / "VOCAB-NOTICE.md").is_file())
            self.assertTrue((staged / "LICENSE").is_file())
            notice = (staged / "VOCAB-NOTICE.md").read_text(encoding="utf-8")
            self.assertIn("CC BY-SA 4.0", notice)
            deps = index_path.read_text(encoding="utf-8")
            self.assertIn("lexis-text-cipher-", deps)


if __name__ == "__main__":
    unittest.main()
