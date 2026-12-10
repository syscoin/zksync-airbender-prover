import hashlib
from pathlib import Path
import tempfile
import unittest

from bench_direct_v33 import VERIFIER_PROFILES, stage_asset, stage_times, verify_outer


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_substituted_profile_asset_digest_fails(self):
        src = self.root / "verifier"
        expected = hashlib.sha256(b"approved verifier").hexdigest()
        src.write_bytes(b"replacement")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            stage_asset(self.root, {"path": "verifier", "sha256": expected},
                        self.root / "staged", executable=True)

    def test_complete_cli_stage_log(self):
        path = self.root / "log"
        path.write_text("INFO proving stages took 150 ms (base 18 ms, unrolled [] ms, "
                        "unified [6, 20] ms, compression [11] ms, wrap Some(95) ms)\n")
        self.assertEqual(stage_times(path), dict(total=150, base=18, unrolled=[],
                                                unified=[6, 20], compression=[11], wrap=95))
        path.write_text("only an outer proof was continued\n")
        with self.assertRaises(ValueError):
            stage_times(path)

    def test_profiles_use_their_qualified_verifier(self):
        self.assertEqual(VERIFIER_PROFILES, {"7-37": "legacy37", "10-37": "compact37", "10-64": "compact64"})

    def test_verifier_must_bind_recursion_identity(self):
        verifier = self.root / "verifier"
        statement = "0x" + "11" * 32
        verifier.write_text(f'#!/bin/sh\n[ "$1" = legacy37 ] && [ "$3" = {statement} ] && [ "$(cat "$2")" = test-wrap ]\n')
        verifier.chmod(0o500)
        raw = self.root / "wrap"
        raw.write_bytes(b"test-wrap")
        with self.assertRaisesRegex(ValueError, "negative controls"):
            verify_outer(verifier, "7-37", raw, statement, "22" * 32, self.root)

    def test_no_op_verifier_cannot_qualify(self):
        verifier = self.root / "verifier"
        verifier.write_text("#!/bin/sh\nexit 0\n")
        verifier.chmod(0o500)
        raw = self.root / "wrap"
        raw.write_bytes(b"test-wrap")
        with self.assertRaisesRegex(ValueError, "negative controls"):
            verify_outer(verifier, "7-37", raw, "11" * 32, "22" * 32, self.root)


if __name__ == "__main__":
    unittest.main()
