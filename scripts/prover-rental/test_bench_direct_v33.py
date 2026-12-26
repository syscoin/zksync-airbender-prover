import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from bench_direct_v33 import (
    EXPORT_FLAGS, POW_PLAN_SCHEMA, VERIFIER_PROFILES, selected_profiles, stage_asset, stage_times,
    validate_profile_pins, verify_outer,
)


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
        self.assertEqual(VERIFIER_PROFILES, {
            "7-37": "legacy37", "10-37": "compact37", "10-64": "compact64",
            "10-37-wrap22": "compact37_wrap22", "10-64-wrap22": "compact64_wrap22",
            "10-64-pow32-21-wrap22": "compact64_pow32_21_wrap22",
        })
        self.assertEqual(EXPORT_FLAGS, {
            "7-37": (), "10-37": (), "10-64": ("--compact64-benchmark",),
            "10-37-wrap22": ("--wrap22-benchmark",),
            "10-64-wrap22": ("--wrap22-benchmark", "--compact64-benchmark"),
            "10-64-pow32-21-wrap22": ("--wrap22-benchmark", "--compact64-benchmark", "--pow32-21-benchmark"),
        })

    def test_each_plan_requires_its_own_geometry(self):
        legacy = ("7-37", "10-37", "10-64")
        wrap22 = ("7-37", "10-37-wrap22", "10-64-wrap22")
        for schema, approved, others in (("direct-v33-full-gpu-v1", legacy, wrap22),
                                         ("direct-v33-wrap22-qualification-v1", wrap22, legacy)):
            with self.subTest(schema=schema):
                plan = {"schema": schema, "profiles": dict.fromkeys(approved)}
                self.assertEqual(selected_profiles(plan, "all"), approved)
                self.assertEqual(selected_profiles(plan, approved[1]), (approved[1],))
                with self.assertRaisesRegex(ValueError, "outside the approved plan"):
                    selected_profiles(plan, others[1])
                plan["profiles"] = dict.fromkeys(others)
                with self.assertRaisesRegex(ValueError, "approved profiles"):
                    selected_profiles(plan, "all")

    def test_pow_plan_checks_the_unselected_comparator(self):
        keys = ("10-64-wrap22", "10-64-pow32-21-wrap22")
        checkout = self.root / "source"
        subprocess.run(["git", "init", "-q", str(checkout)], check=True)
        git = ["git", "-C", str(checkout)]
        subprocess.run([*git, "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                        "commit", "-qm", "fixture", "--allow-empty"], check=True)
        revision = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()

        def asset(name):
            (self.root / name).write_bytes(name.encode())
            return {"path": name, "sha256": hashlib.sha256(name.encode()).hexdigest()}

        specs = {key: {"cli": asset(key), "outer_verifier": asset(key + "-verifier"),
                       "trusted_params": asset("trusted"), "recursion": "ab" * 32,
                       "source_checkout": "source", "source_commit": revision} for key in keys}
        plan = {"schema": POW_PLAN_SCHEMA, "profiles": specs}
        self.assertEqual(selected_profiles(plan, "all"), keys)
        self.assertEqual(selected_profiles(plan, keys[0]), (keys[0],))
        with patch("bench_direct_v33.check_cli") as check:
            validate_profile_pins(plan, self.root, self.root)
            self.assertEqual([c.args[1:3] for c in check.call_args_list],
                             [("gpu", EXPORT_FLAGS[key]) for key in keys])
            check.side_effect = subprocess.CalledProcessError(2, "check-nevm-profile")
            with self.assertRaises(subprocess.CalledProcessError):
                validate_profile_pins(plan, self.root, self.root)
        for field in ("cli", "outer_verifier"):
            with self.subTest(field=field):
                original = specs[keys[1]][field]
                specs[keys[1]][field] = specs[keys[0]][field]
                with self.assertRaisesRegex(ValueError, "own approved"):
                    validate_profile_pins(plan, self.root, self.root)
                specs[keys[1]][field] = original
        specs[keys[1]]["recursion"] = "cd" * 32
        with self.assertRaisesRegex(ValueError, "matching inner recursion"):
            validate_profile_pins(plan, self.root, self.root)
        specs[keys[1]]["recursion"] = specs[keys[0]]["recursion"]
        (self.root / keys[1]).write_bytes(b"substituted CLI")
        with patch("bench_direct_v33.check_cli"), self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            validate_profile_pins(plan, self.root, self.root)
        del specs[keys[1]]
        with self.assertRaisesRegex(ValueError, "approved profiles"):
            selected_profiles(plan, keys[0])

    def test_verifier_must_bind_recursion_identity(self):
        verifier = self.root / "verifier"
        statement = "0x" + "11" * 32
        verifier.write_text(f'#!/bin/sh\n[ "$1" = legacy37 ] && [ "$3" = {statement} ] && [ "$(cat "$2")" = test-wrap ]\n')
        verifier.chmod(0o500)
        raw = self.root / "wrap"
        raw.write_bytes(b"test-wrap")
        with self.assertRaisesRegex(ValueError, "negative controls"):
            verify_outer(verifier, "7-37", raw, statement, "22" * 32, self.root)

    def test_wrap22_dispatch_and_negative_controls(self):
        statement, recursion = "0x" + "11" * 32, "0x" + "22" * 32
        for key, expected_arg in (("10-37-wrap22", "compact37_wrap22"),
                                  ("10-64-wrap22", "compact64_wrap22"),
                                  ("10-64-pow32-21-wrap22", "compact64_pow32_21_wrap22")):
            with self.subTest(profile=key):
                out = self.root / key
                out.mkdir()
                raw, verifier = out / "wrap", out / "verify"
                raw.write_bytes(b"fixture")
                verifier.write_text(
                    f'#!/bin/sh\n[ "$1" = {expected_arg} ] || exit 2\n'
                    f'[ "$3" = {statement} ] && [ "$4" = {recursion} ] && [ "$(cat "$2")" = fixture ]\n'
                )
                verifier.chmod(0o500)
                self.assertEqual(verify_outer(verifier, key, raw, statement, recursion, out), 7)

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
