from __future__ import annotations

import contextlib
import importlib.util
import io
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "build_admin_assets_tested", ROOT / "scripts" / "build_admin_assets.py"
)
assert SPEC and SPEC.loader
assets = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(assets)


class AdminAssetTests(unittest.TestCase):
    def test_line_endings_have_one_canonical_hash_input(self):
        lf = b"const one = 1;\nconst two = 2;\n"
        crlf = lf.replace(b"\n", b"\r\n")
        self.assertEqual(assets._lf_bytes(lf), assets._lf_bytes(crlf))

    def test_committed_assets_are_current(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(assets.check())


if __name__ == "__main__":
    unittest.main()
