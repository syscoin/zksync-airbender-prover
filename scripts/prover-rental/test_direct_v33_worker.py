import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from direct_v33_worker import IDLE_SECONDS, main, pick, run

WIRE = bytes.fromhex("4e430c04 80000000 03")  # 32 zero words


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
            qualification=root / "release.json", output=root / "result", backend="gpu", artifact=None,
        )
        a = self.args
        for path in (a.cli, a.guest_bin, a.guest_text, a.trusted_params, root / "prover-input.json"):
            path.write_bytes(path.name.encode())
        self.release = dict(schema="syscoin-direct-native-genesis-v1", protocol="0.33.2",
                            edge_chain_id=31337, settlement_chain_id=31338, unrolled_prefix=1,
                            proof_profile="native-ext6-nc1", adapter_runtime_keccak256="66" * 32,
                            verification_key_hash="77" * 32,
                            native_genesis="11" * 32, guest_bin_sha256=digest(a.guest_bin),
                            guest_text_sha256=digest(a.guest_text),
                            trusted_params_sha256=digest(a.trusted_params),
                            recursion_hash="0x" + "22" * 32, soundness_mode="ethproofs-soundcalc")
        self.job = dict(schema=1, batch=dict(batch_number=6, chain_id=31337, sl_chain_id=31338,
                                            protocol_version="0.33.2"),
                        previous=dict(batch_number=5), core_genesis="0x" + "11" * 32,
                        public_input="0x" + "33" * 32, guest_sha256="0x" + digest(a.guest_bin),
                        worker_json_sha256="0x" + digest(root / "prover-input.json"),
                        adapter="44" * 20, diamond="55" * 20, adapter_code_hash="66" * 32,
                        verification_key_hash="77" * 32)
        self.pin()
        self.calls = []
        self.wire = WIRE

    def pin(self):
        self.args.qualification.write_text(json.dumps(self.release))
        self.args.qualification_sha256 = digest(self.args.qualification)
        manifest = self.args.job / "manifest.json"
        manifest.write_text(json.dumps(self.job))
        self.args.manifest_sha256 = digest(manifest)

    def cli(self, argv, cwd, check, env=None):
        self.assertTrue(check)
        self.calls.append(argv)
        if argv[1] in ("check-native-profile", "export-native-proof"):
            self.assertEqual(argv[argv.index("--expected-recursion") + 1], self.release["recursion_hash"])
            params = cwd / argv[argv.index("--trusted-params") + 1]
            self.assertEqual(params, cwd / "params.json")
            self.assertEqual(digest(params), self.release["trusted_params_sha256"])
        if argv[1] == "check-native-profile":
            self.assertEqual(argv[2:4], ["--backend", self.args.backend])
            return
        self.assertNotIn("AB_PESSIMISTIC_L1_WHIR_SCHEDULE", env)
        if argv[1] == "prove":
            self.assertNotIn("RECURSION_UNROLLED_LAYERS", env)
            self.assertEqual(argv[argv.index("--target") + 1], "recursion-unified")
            self.assertEqual(argv[argv.index("--soundness-mode") + 1], self.release["soundness_mode"])
            number = json.loads((cwd / "manifest.json").read_bytes())["batch"]["batch_number"]
            self.assertEqual(argv[argv.index("--batch-id") + 1], str(number))
            self.assertEqual(argv[argv.index("--backend") + 1], self.args.backend)
            self.assertEqual((cwd / "witness.json").read_bytes(), b"prover-input.json")
            (cwd / "proof.zlib").write_bytes(b"proof")
        else:
            self.assertEqual(argv[1], "export-native-proof")
            statement = json.loads((cwd / "manifest.json").read_bytes())["public_input"]
            self.assertEqual(argv[argv.index("--expected-statement") + 1], statement)
            self.assertEqual((cwd / "proof.zlib").read_bytes(), b"proof")
            self.assertEqual(argv[-2:], ["--output", "result/proof.nc4"])
            (cwd / argv[-1]).write_bytes(self.wire)

    def test_rejects_foreign_qualifications_before_proving(self):
        for field, value in (("adapter_runtime_keccak256", "88" * 32), ("verification_key_hash", "99" * 32),
                             ("proof_profile", "release"), ("soundness_mode", "pessimistic-conjecture"),
                             ("unrolled_prefix", True), ("unrolled_prefix", 0), ("unrolled_prefix", "1")):
            with self.subTest(field=field, value=value), patch("direct_v33_worker.subprocess.run") as cli:
                with patch.dict(self.release, {field: value}):
                    self.pin()
                    with self.assertRaises(ValueError):
                        run(self.args)
                    cli.assert_not_called()

    def worker_argv(self):
        argv = [str(Path(__file__).with_name("direct_v33_worker.py"))]
        for key, value in vars(self.args).items():
            if value is not None:
                argv.extend(["--" + key.replace("_", "-"), str(value)])
        return argv

    def test_cli_pin_precedes_profile_check_and_queue_poll(self):
        self.args.cli_sha256 = "22" * 32
        for mode in ("job", "pick"):
            if mode == "pick":
                self.args.pick, self.args.job, self.args.manifest_sha256 = self.args.job, None, None
            with self.subTest(mode=mode), patch.object(sys, "argv", self.worker_argv()), \
                    patch("direct_v33_worker.run") as job, patch("direct_v33_worker.pick") as poll, \
                    patch("sys.stderr") as err, self.assertRaises(SystemExit) as stopped:
                main()
            self.assertEqual(stopped.exception.code, 1)
            self.assertIn("SHA-256 mismatch", str(err.write.call_args))
            job.assert_not_called()
            poll.assert_not_called()

    def test_cli_snapshot_is_shared_by_successive_windows(self):
        source = self.args.cli
        self.args.cli_sha256 = digest(source)
        self.args.pick, self.args.job, self.args.manifest_sha256 = self.args.job, None, None
        staged = []

        def capture(task):
            staged.append(task.cli)
            source.write_bytes(b"new release")
            self.assertEqual(task.cli.read_bytes(), b"cli")
            self.assertTrue(os.access(task.cli, os.X_OK))

        with patch.object(sys, "argv", self.worker_argv()), patch("direct_v33_worker.pick", side_effect=capture), \
                patch("direct_v33_worker.time.sleep", side_effect=[None, KeyboardInterrupt]), \
                self.assertRaises(KeyboardInterrupt):
            main()
        self.assertEqual(len(staged), 2)
        self.assertEqual(staged[0], staged[1])
        self.assertFalse(staged[0].exists())

    def test_same_guest_profile_change_requires_new_assignment_and_params(self):
        # Both counted releases use the same guest and NC4 framing.
        a = self.args
        self.release.update(edge_chain_id=5757, settlement_chain_id=57)
        self.job["batch"].update(chain_id=5757, sl_chain_id=57)
        self.pin()
        previous = a.qualification_sha256, a.manifest_sha256
        self.release.update(recursion_hash="0x" + "88" * 32,
                            trusted_params_sha256=hashlib.sha256(b"new params").hexdigest(),
                            adapter_runtime_keccak256="99" * 32, verification_key_hash="aa" * 32)
        self.pin()
        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli):
            with self.assertRaisesRegex(ValueError, "release domain"):
                run(a)
            self.job.update(adapter="bb" * 20, adapter_code_hash="99" * 32,
                            verification_key_hash="aa" * 32)
            self.pin()
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                run(a)
            self.assertFalse(self.calls)
            self.assertFalse(a.output.exists())
            a.trusted_params.write_bytes(b"new params")
            run(a)
        self.assertEqual([cmd[1] for cmd in self.calls],
                         ["check-native-profile", "prove", "export-native-proof"])
        receipt = json.loads((a.output / "receipt.json").read_bytes())
        self.assertEqual(receipt["recursion_hash"], self.release["recursion_hash"])
        self.assertNotEqual(receipt["qualification_sha256"], previous[0])
        self.assertNotEqual(receipt["manifest_sha256"], previous[1])
        self.assertEqual(receipt["qualification_sha256"], a.qualification_sha256)
        self.assertEqual(receipt["manifest_sha256"], a.manifest_sha256)

    def test_wrong_cli_stops_before_proving(self):
        with patch("direct_v33_worker.subprocess.run") as cli:
            cli.side_effect = subprocess.CalledProcessError(2, "check-native-profile")
            with self.assertRaises(subprocess.CalledProcessError):
                run(self.args)
            cli.assert_called_once()
            self.assertEqual(cli.call_args.args[0][1], "check-native-profile")
            self.assertFalse(self.args.output.exists())

    def test_replay_verifies_both_artifact_and_statement(self):
        a = self.args
        self.wire = bytes.fromhex("4e430c04 04000000 01020304")  # one literal tail word
        a.artifact = a.job / "saved.zlib"
        a.artifact.write_bytes(b"proof")
        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli):
            a.artifact_sha256 = "00" * 32
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                run(a)
            self.assertFalse(a.output.exists())
            a.artifact_sha256 = digest(a.artifact)
            run(a)
        self.assertEqual([cmd[1] for cmd in self.calls],
                         ["check-native-profile", "check-native-profile", "export-native-proof"])
        self.assertEqual({p.name for p in a.output.iterdir()}, {"proof.nc4", "receipt.json"})
        self.assertEqual(json.loads((a.output / "receipt.json").read_text()), dict(
            batch_number=6, public_input=self.job["public_input"], recursion_hash=self.release["recursion_hash"],
            qualification_sha256=a.qualification_sha256, manifest_sha256=a.manifest_sha256,
            proof_sha256=hashlib.sha256(self.wire).hexdigest()))

    def test_invalid_native_sidecar_keeps_output_absent(self):
        limit = 2 * 1024 * 1024
        for reason, wire in (
            ("truncated", WIRE[:8]),
            ("oversized wire", WIRE.ljust(limit + 1, b"\0")),
            ("raw words", bytes(12)),
            ("wrong version", WIRE[:3] + b"\x03" + WIRE[4:]),
            ("empty stream", WIRE[:4] + bytes(4) + WIRE[8:]),
            ("partial word", WIRE[:4] + (127).to_bytes(4, "little") + WIRE[8:]),
            ("oversized stream", WIRE[:4] + (limit + 4).to_bytes(4, "little") + WIRE[8:]),
        ):
            self.wire = wire
            with self.subTest(reason=reason), patch("direct_v33_worker.subprocess.run", side_effect=self.cli):
                with self.assertRaisesRegex(ValueError, "native proof"):
                    run(self.args)
                self.assertFalse(self.args.output.exists())

    @patch.dict(os.environ, RECURSION_UNROLLED_LAYERS="0", AB_PESSIMISTIC_L1_WHIR_SCHEDULE="other")
    def test_mutation_after_snapshot_preserves_worker_inputs(self):
        def mutate(argv, cwd, check, **kwargs):
            self.args.guest_text.write_bytes(b"changed")
            self.assertEqual((cwd / "app.text").read_bytes(), b"text")
            return self.cli(argv, cwd, check, **kwargs)
        with patch("direct_v33_worker.subprocess.run", side_effect=mutate):
            run(self.args)
        self.assertEqual((self.args.output / "proof.nc4").read_bytes(), WIRE)
        self.assertEqual(self.calls[0][4:], self.calls[-1][-6:-2])
        self.assertFalse(any(arg.endswith("-benchmark") for arg in self.calls[-1]))

    def test_death_before_publication_allows_fresh_attempt(self):
        # A genuine SIGKILL during export leaves the private staging directory behind.
        self.args.cli.write_text(
            "#!/bin/sh\n[ \"$1\" = check-native-profile ] && exit 0\nif [ \"$1\" = prove ]; then touch proof.zlib; exit 0; fi\n"
            "echo partial > result/proof.nc4\nkill -KILL \"$PPID\"\n"
        )
        self.args.cli.chmod(0o700)
        self.args.cli_sha256 = digest(self.args.cli)
        argv = [sys.executable, *self.worker_argv()]
        result = subprocess.run(argv, env={**os.environ, "TMPDIR": self.tmp.name})
        self.assertEqual(result.returncode, -signal.SIGKILL)
        self.assertFalse(self.args.output.exists())
        self.args.backend = "cpu"
        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli):
            run(self.args)
        self.assertEqual((self.args.output / "proof.nc4").read_bytes(), WIRE)
        self.assertEqual(self.calls[0][4:], self.calls[-1][-6:-2])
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
            if argv[1] == "export-native-proof":
                self.args.output.write_bytes(b"winner")
        with patch("direct_v33_worker.subprocess.run", side_effect=competing):
            with self.assertRaises(FileExistsError):
                run(self.args)
            with self.assertRaises(FileExistsError):
                run(self.args)
        self.assertEqual(self.args.output.read_bytes(), b"winner")
        self.assertEqual(len(self.calls), 3)

    def queue(self, *numbers):
        clock = patch("direct_v33_worker.time")
        self.sleep = clock.start().sleep
        self.addCleanup(clock.stop)
        a = self.args
        a.output.mkdir()
        a.pick = a.job
        a.cli.write_text("""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

argv = sys.argv
assert argv[1:3] == ['prove-batch', '--stream']
assert argv[argv.index('--input-type') + 1] == 'prover-input-json'
assert argv[argv.index('--target') + 1] == 'recursion-unified'
assert argv[argv.index('--soundness-mode') + 1] == 'ethproofs-soundcalc'
assert argv[argv.index('--backend') + 1] == 'gpu'
assert Path(argv[argv.index('--bin') + 1]).read_bytes() == b'guest'
assert Path(argv[argv.index('--text') + 1]).read_bytes() == b'text'
assert 'RECURSION_UNROLLED_LAYERS' not in os.environ
with open('stream.log', 'a', buffering=1) as log:
    print('start', file=log)
    for line in sys.stdin:
        number, path = json.loads(line)
        stage = Path(path)
        assert stage.is_absolute() and stage.parent.samefile(Path.cwd())
        assert json.loads((stage / 'manifest.json').read_bytes())['batch']['batch_number'] == number
        assert (stage / 'witness.json').read_bytes() == b'prover-input.json'
        print(number, file=log)
        (stage / 'proof.zlib').write_bytes(b'proof')
        if Path(f'fail-{number}').exists():
            sys.exit(1)
        print('prover timing')
        print('proof-ready', number + int(Path(f'wrong-{number}').exists()), flush=True)
    if Path('hang-on-close').exists():
        import time
        time.sleep(10)
    print('stop', file=log)
""")
        a.cli.chmod(0o700)
        return self.publish(".active-a1", *numbers)

    def publish(self, generation, *numbers, offset=0):
        a = self.args
        q = a.job / generation
        q.mkdir()
        self.live = (q / ".live").open("wb")
        self.addCleanup(self.live.close)
        self.live.write(a.qualification_sha256.encode("ascii"))
        self.live.flush()
        fcntl.flock(self.live, fcntl.LOCK_EX)
        (a.pick / "active").write_text(q.name)
        result = []
        for n in numbers:
            statement = f"0x{n + offset:064x}"
            name = f"0x{'11'*32}-31338-0x{'55'*20}-{n}-{statement}"
            job = a.pick / name
            job.mkdir()
            (job / "prover-input.json").write_bytes(b"prover-input.json")
            manifest = job / "manifest.json"
            manifest.write_text(json.dumps(dict(self.job, batch=dict(self.job["batch"], batch_number=n),
                                               previous=dict(batch_number=n-1), public_input=statement)))
            (q / name).write_text(digest(manifest))
            result.append((q / name, a.output / f"{a.qualification_sha256}-{digest(manifest)}"))
        return result

    def test_refill_during_export_and_idle_reuses_prover_without_holding_slots(self):
        (_, first), (next_job, second), (later, third) = self.queue(3, 5, 8)
        next_job.rename(next_job.with_name(".next"))
        later.rename(later.with_name(".later"))

        def refill(argv, *args, **kwargs):
            self.cli(argv, *args, **kwargs)
            if argv[1] == "export-native-proof" and not first.exists():
                next_job.with_name(".next").rename(next_job)

        def poll(seconds):
            self.assertEqual(seconds, 1)
            self.assertTrue(second.exists())
            with (self.args.output / ".slot-5").open("ab") as slot:
                fcntl.flock(slot, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self.sleep.call_count == IDLE_SECONDS:
                later.with_name(".later").rename(later)

        self.sleep.side_effect = poll
        with patch("direct_v33_worker.subprocess.run", side_effect=refill):
            pick(self.args)
            pick(self.args)
        self.assertTrue(third.exists())
        self.assertEqual(self.sleep.call_count, 2 * IDLE_SECONDS)
        self.assertEqual((self.args.output / "stream.log").read_text().splitlines(),
                         ["start", "3", "5", "8", "stop"])

    def test_session_cap_counts_jobs_across_scans(self):
        (done, first), (next_job, second), (later, third) = self.queue(3, 4, 5)
        next_job.rename(next_job.with_name(".next"))
        later.rename(later.with_name(".later"))

        def refill(seconds):
            if self.sleep.call_count == 1:
                self.assertTrue(first.exists())
                done.unlink()
                next_job.with_name(".next").rename(next_job)
                later.with_name(".later").rename(later)

        self.sleep.side_effect = refill
        with patch("direct_v33_worker.MAX_WINDOW", 2), patch(
            "direct_v33_worker.subprocess.run", side_effect=self.cli
        ):
            pick(self.args)
            self.assertTrue(second.exists())
            self.assertFalse(third.exists())
            self.sleep.assert_called_once_with(1)
            pick(self.args)
        self.assertTrue(third.exists())
        self.assertEqual((self.args.output / "stream.log").read_text().splitlines(),
                         ["start", "3", "4", "stop", "start", "5", "stop"])

    def test_skip_active_and_completed_jobs_then_retry_after_exit(self):
        (_, first), (_, second), (_, third) = self.queue(9, 10, 15)
        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli):
            with (self.args.output / ".slot-9").open("ab") as active:
                fcntl.flock(active, fcntl.LOCK_EX)
                pick(self.args)
            self.assertFalse(first.exists())
            self.assertEqual((second / "proof.nc4").read_bytes(), WIRE)
            self.assertEqual(json.loads((third / "receipt.json").read_bytes())["batch_number"], 15)
            pick(self.args)
            pick(self.args)
        self.assertEqual((first / "proof.nc4").read_bytes(), WIRE)
        self.assertEqual(len(self.calls), 6)
        self.assertEqual((self.args.output / "stream.log").read_text().splitlines(),
                         ["start", "10", "15", "stop", "start", "9", "stop"])

    def test_interrupted_claim_holds_slot_through_prover_reap(self):
        self.queue(3)

        def reap():
            process.kill.assert_called_once_with()
            with (self.args.output / ".slot-3").open("ab") as slot:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(slot, fcntl.LOCK_EX | fcntl.LOCK_NB)

        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli), \
                patch("direct_v33_worker.subprocess.Popen") as start:
            process = start.return_value
            process.stdout.__iter__.side_effect = SystemExit(128 + signal.SIGTERM)
            process.communicate.side_effect = reap
            with self.assertRaises(SystemExit):
                pick(self.args)
            process.communicate.assert_called_once_with()

    def test_sigterm_reaps_busy_prover_before_slot_reuse(self):
        (_, output), = self.queue(3)
        a = self.args
        a.job = a.manifest_sha256 = None
        a.cli.write_text("""#!/usr/bin/env python3
import fcntl, sys, time
from pathlib import Path

if sys.argv[1] == "check-native-profile":
    sys.exit(0)
assert sys.argv[1] == "prove-batch" and sys.stdin.readline()
with open("gpu", "wb") as gpu:
    fcntl.flock(gpu, fcntl.LOCK_EX)
    Path("busy").touch()
    for _ in range(1000):
        if not Path("busy").exists():
            break
        time.sleep(0.01)
""")
        a.cli_sha256 = digest(a.cli)
        busy = a.output / "busy"
        with subprocess.Popen([sys.executable, *self.worker_argv()],
                              env={**os.environ, "TMPDIR": self.tmp.name}) as worker:
            try:
                deadline = time.monotonic() + 5
                while not busy.exists():
                    self.assertIsNone(worker.poll())
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
                with (a.output / ".slot-3").open("ab") as slot, (a.output / "gpu").open("ab") as gpu:
                    flags = fcntl.LOCK_EX | fcntl.LOCK_NB
                    for file in (slot, gpu):
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(file, flags)
                    # Signal only the picker, as a service restart by PID would.
                    worker.terminate()
                    self.assertEqual(worker.wait(timeout=5), 128 + signal.SIGTERM)
                    fcntl.flock(slot, flags)
                    fcntl.flock(gpu, flags)
            finally:
                busy.unlink(missing_ok=True)
                if worker.poll() is None:
                    worker.kill()
        self.assertFalse(output.exists())
        self.assertFalse(list(a.output.glob(".v33-worker-*")))

    def test_stuck_shutdown_reaps_prover_and_keeps_published_result(self):
        (_, output), = self.queue(3)
        (self.args.output / "hang-on-close").touch()
        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli), \
                patch("direct_v33_worker.SHUTDOWN_SECONDS", 0.25):
            with self.assertRaises(subprocess.CalledProcessError) as error:
                pick(self.args)
            self.assertEqual(error.exception.returncode, -signal.SIGKILL)
            pick(self.args)
        self.assertEqual((output / "proof.nc4").read_bytes(), WIRE)
        self.assertEqual((self.args.output / "stream.log").read_text().splitlines(), ["start", "3"])

    def test_stream_failure_keeps_completed_job_and_releases_claim(self):
        (_, first), (later, second) = self.queue(3, 11)
        hidden = later.rename(later.with_name(".next"))
        self.sleep.side_effect = lambda _: hidden.rename(later) if hidden.exists() else None
        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli):
            for error in ("fail", "wrong"):
                marker = self.args.output / f"{error}-11"
                marker.touch()
                with self.assertRaisesRegex(ValueError, "acknowledg"):
                    pick(self.args)
                self.assertTrue(first.exists())
                self.assertFalse(second.exists())
                marker.unlink()
            pick(self.args)
        self.assertTrue(second.exists())
        self.assertEqual((self.args.output / "stream.log").read_text().splitlines().count("3"), 1)

    def test_restart_or_receipt_retires_inflight_job(self):
        (marker, output), = self.queue(6)

        def retire(argv, *args, **kwargs):
            self.cli(argv, *args, **kwargs)
            if argv[1] == "check-native-profile":
                marker.unlink()

        sha = marker.read_bytes()
        with patch("direct_v33_worker.subprocess.run", side_effect=retire):
            pick(self.args)
        self.assertEqual(len(self.calls), 1)
        marker.write_bytes(sha)
        replacement = []

        def restart(argv, *args, **kwargs):
            self.cli(argv, *args, **kwargs)
            if argv[1] == "export-native-proof" and not replacement:
                self.live.close()
                replacement.extend(self.publish(".active-b2", 6, offset=1))

        with patch("direct_v33_worker.subprocess.run", side_effect=restart):
            pick(self.args)
        self.assertFalse(output.exists())
        (_, new_output), = replacement
        self.assertEqual(json.loads((new_output / "receipt.json").read_bytes())["public_input"],
                         f"0x{7:064x}")
        self.assertEqual((self.args.output / "stream.log").read_text().splitlines(),
                         ["start", "6", "6", "stop"])

    def test_dead_generation_with_leftover_files_is_idle(self):
        self.queue(6)
        self.live.close()
        with patch("direct_v33_worker.subprocess.run") as cli:
            pick(self.args)
            cli.assert_not_called()

    def test_picker_keeps_distinct_results_for_the_same_manifest(self):
        (marker, old), = self.queue(6)
        old.mkdir()
        # Reformatting the approved JSON changes the publisher's lookup path.
        self.args.qualification.write_text(json.dumps(self.release, indent=2))
        sha = digest(self.args.qualification)
        self.args.qualification_sha256 = "0x" + sha.upper()
        # Both publisher and worker have intentionally moved to the new profile.
        self.live.seek(0)
        self.live.write(sha.encode("ascii"))
        self.live.flush()
        current = self.args.output / f"{sha}-{marker.read_text()}"
        self.assertNotEqual(old, current)
        with patch("direct_v33_worker.subprocess.run", side_effect=self.cli):
            pick(self.args)
        self.assertEqual(list(old.iterdir()), [])
        receipt = json.loads((current / "receipt.json").read_bytes())
        self.assertEqual(receipt["qualification_sha256"], sha)
        self.assertEqual(receipt["manifest_sha256"], marker.read_text())

    def test_publisher_and_worker_must_agree_before_pickup(self):
        self.release["sysgeth"] = "ab" * 20
        self.pin()
        publisher = self.args.qualification_sha256
        (marker, _), = self.queue(6)
        original = marker.read_bytes()
        self.release["sysgeth"] = "cd" * 20
        self.pin()
        worker = self.args.qualification_sha256
        self.assertNotEqual(worker, publisher)
        with patch("direct_v33_worker.subprocess.Popen") as process, self.assertRaises(ValueError) as err:
            pick(self.args)
        self.assertIn(worker, str(err.exception))
        self.assertIn(publisher, str(err.exception))
        self.assertEqual(marker.read_bytes(), original)
        self.assertEqual(list(self.args.output.iterdir()), [])
        process.assert_not_called()

    def test_unpinned_live_publisher_requires_upgrade(self):
        self.queue(6)
        self.live.truncate(0)
        with self.assertRaisesRegex(ValueError, "publisher qualification"):
            pick(self.args)
        self.assertEqual(list(self.args.output.iterdir()), [])

    def test_picker_checks_manifest_before_proving(self):
        (marker, _), = self.queue(6)
        marker.write_text("ab" * 32)
        with patch("direct_v33_worker.subprocess.run") as cli, self.assertRaises(ValueError):
            pick(self.args)
        cli.assert_not_called()

    def test_export_error_keeps_output_absent(self):
        def failing(argv, cwd, check, **kwargs):
            self.cli(argv, cwd, check, **kwargs)
            if argv[1] == "export-native-proof":
                raise subprocess.CalledProcessError(1, argv)
        with patch("direct_v33_worker.subprocess.run", side_effect=failing):
            with self.assertRaises(subprocess.CalledProcessError):
                run(self.args)
        self.assertFalse(self.args.output.exists())


if __name__ == "__main__":
    unittest.main()
