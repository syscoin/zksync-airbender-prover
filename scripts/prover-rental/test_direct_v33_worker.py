import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from direct_v33_worker import pick, run


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.args = SimpleNamespace(
            job=root, cli=root / "cli", guest_bin=root / "guest",
            guest_text=root / "text", trusted_params=root / "params",
            qualification=root / "release.json", output=root / "result.bin", backend="gpu", rc1_benchmark=False,
        )
        a = self.args
        for path in (a.cli, a.guest_bin, a.guest_text, a.trusted_params, root / "prover-input.json"):
            path.write_bytes(path.name.encode())
        self.release = dict(schema="syscoin-direct-gkr-genesis-v1", protocol="0.33.2",
                            edge_chain_id=31337, settlement_chain_id=31338, unrolled_prefix=0,
                            native_genesis="11" * 32, guest_bin_sha256=digest(a.guest_bin),
                            guest_text_sha256=digest(a.guest_text),
                            trusted_params_sha256=digest(a.trusted_params),
                            recursion_hash="0x" + "22" * 32, soundness_mode="pessimistic-conjecture")
        self.job = dict(schema=1, batch=dict(batch_number=6, chain_id=31337, sl_chain_id=31338,
                                            protocol_version="0.33.2"),
                        previous=dict(batch_number=5), core_genesis="0x" + "11" * 32,
                        public_input="0x" + "33" * 32, guest_sha256="0x" + digest(a.guest_bin),
                        worker_json_sha256="0x" + digest(root / "prover-input.json"),
                        adapter="44" * 20, diamond="55" * 20, adapter_code_hash="66" * 32,
                        verification_key_hash="77" * 32)
        self.pin()
        self.calls = []

    def pin(self):
        self.args.qualification.write_text(json.dumps(self.release))
        self.args.qualification_sha256 = digest(self.args.qualification)
        manifest = self.args.job / "manifest.json"
        manifest.write_text(json.dumps(self.job))
        self.args.manifest_sha256 = digest(manifest)

    def cli(self, argv, cwd, check, env=None):
        self.assertTrue(check)
        self.calls.append(argv)
        if argv[1] == "check-nevm-profile":
            self.assertEqual(argv[2:4], ["--backend", self.args.backend])
            return
        self.assertNotIn("AB_PESSIMISTIC_L1_WHIR_SCHEDULE", env)
        if argv[1] == "prove":
            self.assertEqual(env["RECURSION_UNROLLED_LAYERS"], "0")
            self.assertEqual(argv[argv.index("--target") + 1], "l1")
            number = json.loads((cwd / "manifest.json").read_bytes())["batch"]["batch_number"]
            self.assertEqual(argv[argv.index("--batch-id") + 1], str(number))
            self.assertEqual(argv[argv.index("--backend") + 1], self.args.backend)
            self.assertEqual((cwd / "witness.json").read_bytes(), b"prover-input.json")
            (cwd / "proof.zlib").write_bytes(b"proof")
        else:
            self.assertEqual(argv[1], "export-nevm-proof")
            statement = json.loads((cwd / "manifest.json").read_bytes())["public_input"]
            self.assertEqual(argv[argv.index("--expected-statement") + 1], statement)
            self.assertEqual(argv[argv.index("--expected-recursion") + 1], self.release["recursion_hash"])
            self.assertEqual((cwd / "params.json").read_bytes(), b"params")
            self.assertEqual((cwd / "proof.zlib").read_bytes(), b"proof")
            (cwd / "wrap.bin").write_bytes(b"wrap")

    def test_rc1_export_needs_operator_and_qualification_opt_in(self):
        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli) as cli:
            self.args.rc1_benchmark = True
            with self.assertRaisesRegex(ValueError, "proof profiles"):
                run(self.args)
            self.release["proof_profile"] = "compact64-wrap22-32-21-benchmark"
            self.pin()
            self.args.rc1_benchmark = False
            with self.assertRaisesRegex(ValueError, "proof profiles"):
                run(self.args)
            cli.assert_not_called()
            self.args.rc1_benchmark = True
            run(self.args)
        self.assertEqual([cmd[1] for cmd in self.calls], ["check-nevm-profile", "prove", "export-nevm-proof"])
        self.assertEqual(self.calls[0][4:], self.calls[-1][-3:])
        self.assertEqual(self.calls[0][4:], [
            "--wrap22-benchmark", "--compact64-benchmark", "--pow32-21-benchmark",
        ])

    def test_wrong_cli_stops_before_proving(self):
        for rc1 in (False, True):
            self.args.rc1_benchmark = rc1
            self.release["proof_profile"] = "compact64-wrap22-32-21-benchmark" if rc1 else "release"
            self.pin()
            with self.subTest(rc1=rc1), patch("direct_v33_worker.subprocess.run") as cli:
                cli.side_effect = subprocess.CalledProcessError(2, "check-nevm-profile")
                with self.assertRaises(subprocess.CalledProcessError):
                    run(self.args)
                cli.assert_called_once()
                self.assertEqual(cli.call_args.args[0][1], "check-nevm-profile")
                self.assertFalse(self.args.output.exists())

    def test_require_zero_unrolled_prefix(self):
        for value in (None, False, 1, "0"):
            with self.subTest(value=value), patch("direct_v33_worker.subprocess.run") as cli:
                self.release["unrolled_prefix"] = value
                self.pin()
                with self.assertRaisesRegex(ValueError, "zero-unrolled"):
                    run(self.args)
                cli.assert_not_called()

    @patch.dict(os.environ, RECURSION_UNROLLED_LAYERS="1", AB_PESSIMISTIC_L1_WHIR_SCHEDULE="other")
    def test_mutation_after_snapshot_preserves_worker_inputs(self):
        def mutate(argv, cwd, check, **kwargs):
            self.args.guest_text.write_bytes(b"changed")
            self.assertEqual((cwd / "app.text").read_bytes(), b"text")
            return self.cli(argv, cwd, check, **kwargs)
        with patch("direct_v33_worker.subprocess.run", side_effect=mutate):
            run(self.args)
        self.assertEqual(self.args.output.read_bytes(), b"wrap")
        self.assertEqual(self.calls[0][4:], [])
        self.assertFalse(any(arg.endswith("-benchmark") for arg in self.calls[-1]))

    def test_death_before_publication_allows_fresh_attempt(self):
        # A genuine SIGKILL during export leaves the private staging directory behind.
        self.args.cli.write_text(
            "#!/bin/sh\n[ \"$1\" = check-nevm-profile ] && exit 0\nif [ \"$1\" = prove ]; then touch proof.zlib; exit 0; fi\n"
            "echo partial > wrap.bin\nkill -KILL \"$PPID\"\n"
        )
        self.args.cli.chmod(0o700)
        import sys
        argv = [sys.executable, str(Path(__file__).with_name("direct_v33_worker.py"))]
        for key, value in vars(self.args).items():
            if value is False:
                continue
            argv.extend(["--" + key.replace("_", "-"), str(value)])
        self.assertEqual(subprocess.run(argv).returncode, -signal.SIGKILL)
        self.assertFalse(self.args.output.exists())
        self.args.backend = "cpu"
        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli):
            run(self.args)
        self.assertEqual(self.args.output.read_bytes(), b"wrap")
        self.assertEqual(self.calls[0][4:], [])
        self.assertFalse(any(arg.endswith("-benchmark") for arg in self.calls[-1]))

    def test_changed_files_rejected_before_cli(self):
        for path in [self.args.job / "manifest.json", self.args.qualification, self.args.guest_bin,
                     self.args.guest_text, self.args.trusted_params, self.args.job / "prover-input.json"]:
            with self.subTest(path=path), patch("direct_v33_worker.subprocess.run") as cli:
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                with self.assertRaises(ValueError):
                    run(self.args)
                cli.assert_not_called()
                path.write_bytes(original)

    def test_changed_domain_rejected_even_with_updated_job_pin(self):
        self.job["batch"]["sl_chain_id"] = 57
        self.pin()
        with patch("direct_v33_worker.subprocess.run") as cli, self.assertRaises(ValueError):
            run(self.args)
        cli.assert_not_called()

    def test_export_failure_and_competing_publication(self):
        def competing(argv, cwd, check, **kwargs):
            self.cli(argv, cwd, check, **kwargs)
            if argv[1] == "export-nevm-proof":
                self.args.output.write_bytes(b"winner")
        with patch("direct_v33_worker.subprocess.run", side_effect=competing):
            with self.assertRaises(FileExistsError):
                run(self.args)
            with self.assertRaises(FileExistsError):
                run(self.args)
        self.assertEqual(self.args.output.read_bytes(), b"winner")
        self.assertEqual(len(self.calls), 3)

    def queue(self, *numbers):
        a = self.args
        a.output.mkdir()
        a.pick = a.job
        q = a.job / ".active-a1"
        q.mkdir()
        self.live = (q / ".live").open("wb")
        self.addCleanup(self.live.close)
        fcntl.flock(self.live, fcntl.LOCK_EX)
        (a.pick / "active").write_text(q.name)
        result = []
        for n in numbers:
            statement = f"0x{n:064x}"
            name = f"0x{'11'*32}-31338-0x{'55'*20}-{n}-{statement}"
            job = a.pick / name
            job.mkdir()
            (job / "prover-input.json").write_bytes(b"prover-input.json")
            manifest = job / "manifest.json"
            manifest.write_text(json.dumps(dict(self.job, batch=dict(self.job["batch"], batch_number=n),
                                               previous=dict(batch_number=n-1), public_input=statement)))
            (q / name).write_text(digest(manifest))
            result.append((q / name, a.output / f"{a.qualification_sha256}-{digest(manifest)}.bin"))
        return result

    def test_skip_active_and_completed_jobs_then_retry_after_exit(self):
        (_, first), (_, second) = self.queue(9, 10)
        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli):
            with (self.args.output / ".slot-9").open("ab") as active:
                fcntl.flock(active, fcntl.LOCK_EX)
                pick(self.args)
            self.assertFalse(first.exists())
            self.assertEqual(second.read_bytes(), b"wrap")
            pick(self.args)
            pick(self.args)
        self.assertEqual(first.read_bytes(), b"wrap")
        self.assertEqual(len(self.calls), 6)

    def test_restart_or_receipt_retires_inflight_job(self):
        (marker, output), = self.queue(6)

        def retire(argv, *args, **kwargs):
            self.cli(argv, *args, **kwargs)
            if argv[1] == "check-nevm-profile":
                marker.unlink()

        sha = marker.read_bytes()
        with patch("direct_v33_worker.subprocess.run", side_effect=retire):
            pick(self.args)
        self.assertEqual(len(self.calls), 1)
        marker.write_bytes(sha)

        def restart(argv, *args, **kwargs):
            self.cli(argv, *args, **kwargs)
            if argv[1] == "export-nevm-proof":
                (self.args.pick / "active").write_text(".active-b2")

        with patch("direct_v33_worker.subprocess.run", side_effect=restart):
            pick(self.args)
        self.assertFalse(output.exists())

    def test_dead_generation_with_leftover_files_is_idle(self):
        self.queue(6)
        self.live.close()
        with patch("direct_v33_worker.subprocess.run") as cli:
            pick(self.args)
            cli.assert_not_called()

    def test_picker_checks_manifest_before_proving(self):
        (marker, _), = self.queue(6)
        marker.write_text("ab" * 32)
        with patch("direct_v33_worker.subprocess.run") as cli, self.assertRaises(ValueError):
            pick(self.args)
        cli.assert_not_called()

    def test_export_error_keeps_output_absent(self):
        def failing(argv, cwd, check, **kwargs):
            self.cli(argv, cwd, check, **kwargs)
            if argv[1] == "export-nevm-proof":
                raise subprocess.CalledProcessError(1, argv)
        with patch("direct_v33_worker.subprocess.run", side_effect=failing):
            with self.assertRaises(subprocess.CalledProcessError):
                run(self.args)
        self.assertFalse(self.args.output.exists())


if __name__ == "__main__":
    unittest.main()
