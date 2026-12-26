#!/usr/bin/env python3
"""Prove sealed direct-v33 jobs and export verified native Core sidecars."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile
import time

MAX_PROOF_BYTES = 2 * 1024 * 1024
MAX_WINDOW = 256
IDLE_SECONDS = 5
SHUTDOWN_SECONDS = 30


def fixed_hex(value, size=32):
    if not isinstance(value, str) or not re.fullmatch(
        rf"(?:0x)?[a-fA-F0-9]{{{size * 2}}}", value
    ):
        raise ValueError(f"expected a {size}-byte hex string")
    return value.removeprefix("0x").lower()


def snapshot(source, target, expected):
    expected = fixed_hex(expected)
    digest = hashlib.sha256()
    # Reject special files before reading, including FIFOs that otherwise block.
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as reader, target.open("xb") as writer:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"expected a regular file: {source}")
        while chunk := reader.read(1024 * 1024):
            digest.update(chunk)
            writer.write(chunk)
    if digest.hexdigest() != expected:
        raise ValueError(f"SHA-256 mismatch for {source}")


def positive_uint(value):
    if type(value) is not int or not 0 < value < 2**64:
        raise ValueError("expected a positive uint64")
    return value


def check_job(job, release):
    if type(job["schema"]) is not int or job["schema"] != 1:
        raise ValueError("unknown server job schema")
    if release["schema"] != "syscoin-direct-native-genesis-v1":
        raise ValueError("unknown Era qualification schema")
    if type(release.get("unrolled_prefix")) is not int or release["unrolled_prefix"] != 1:
        raise ValueError("expected the one-prefix NC1 recursion profile")
    batch = job["batch"]
    number = positive_uint(batch["batch_number"])
    prior = job["previous"]["batch_number"]
    if type(prior) is not int or prior != number - 1:
        raise ValueError("batch records are not consecutive")
    if (
        positive_uint(batch["chain_id"]) != positive_uint(release["edge_chain_id"])
        or positive_uint(batch["sl_chain_id"]) != positive_uint(release["settlement_chain_id"])
        or not re.fullmatch(r"0\.33\.[0-9]+", release["protocol"])
        or batch["protocol_version"] != release["protocol"]
        or fixed_hex(job["core_genesis"]) != fixed_hex(release["native_genesis"])
        or fixed_hex(job["guest_sha256"]) != fixed_hex(release["guest_bin_sha256"])
        or fixed_hex(job["adapter_code_hash"]) != fixed_hex(release["adapter_runtime_keccak256"])
        or fixed_hex(job["verification_key_hash"]) != fixed_hex(release["verification_key_hash"])
        or release["soundness_mode"] != "ethproofs-soundcalc"
        or release.get("proof_profile") != "native-ext6-nc1"
    ):
        raise ValueError("server job differs from approved release domain")
    fixed_hex(job["public_input"])
    fixed_hex(release["recursion_hash"])
    for key, size in (("diamond", 20), ("adapter", 20), ("adapter_code_hash", 32),
                      ("verification_key_hash", 32)):
        if int(fixed_hex(job[key], size), 16) == 0:
            raise ValueError(f"missing deployment pin: {key}")
    return number


def sync_dir(path):
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def run(args, current=lambda: True, stream=None):
    output = args.output.absolute()
    cli = str(args.cli.resolve(strict=True))
    if os.path.lexists(output):
        raise FileExistsError(f"output already exists: {output}")
    with tempfile.TemporaryDirectory(prefix=".v33-worker-", dir=output.parent) as name:
        stage = Path(name)
        snapshot(args.job / "manifest.json", stage / "manifest.json", args.manifest_sha256)
        snapshot(args.qualification, stage / "qualification.json", args.qualification_sha256)
        job = json.loads((stage / "manifest.json").read_bytes())
        release = json.loads((stage / "qualification.json").read_bytes())
        number = check_job(job, release)
        for source, filename, digest in (
            (args.job / "prover-input.json", "witness.json", job["worker_json_sha256"]),
            (args.guest_bin, "app.bin", release["guest_bin_sha256"]),
            (args.guest_text, "app.text", release["guest_text_sha256"]),
            (args.trusted_params, "params.json", release["trusted_params_sha256"]),
        ):
            snapshot(source, stage / filename, digest)
        env = os.environ.copy()
        for name in ("RECURSION_UNROLLED_LAYERS", "AB_PESSIMISTIC_L1_WHIR_SCHEDULE"):
            env.pop(name, None)
        guest = ["--bin", "app.bin", "--text", "app.text"]
        profile = ["--expected-recursion", release["recursion_hash"], "--trusted-params", "params.json"]
        subprocess.run([cli, "check-native-profile", "--backend", args.backend, *profile],
                       cwd=stage, check=True, env=env)
        if not current():
            return
        if args.artifact:
            snapshot(args.artifact, stage / "proof.zlib", args.artifact_sha256)
        elif stream is not None:
            stream(cli, stage, number, release["soundness_mode"], env)
        else:
            subprocess.run([
                cli, "prove", *guest, "--target", "recursion-unified", "--backend", args.backend,
                "--soundness-mode", release["soundness_mode"], "--batch-id", str(number),
                "--input-type", "prover-input-json", "--input-file", "witness.json",
                "--output-dir", ".", "--output-file", "proof.zlib",
            ], cwd=stage, check=True, env=env)
        result = stage / "result"
        result.mkdir()
        subprocess.run([
            cli, "export-native-proof", *guest, "--proof", "proof.zlib",
            "--expected-statement", job["public_input"], *profile, "--output", "result/proof.nc4",
        ], cwd=stage, check=True, env=env)
        with (result / "proof.nc4").open("rb") as f:
            proof = f.read(MAX_PROOF_BYTES + 1)
        if not 9 <= len(proof) <= MAX_PROOF_BYTES or proof[:4] != b"NC\x0c\x04":
            raise ValueError("invalid native proof sidecar")
        decoded_size = int.from_bytes(proof[4:8], "little")
        if not 0 < decoded_size <= MAX_PROOF_BYTES or decoded_size % 4:
            raise ValueError("invalid native proof stream length")
        receipt = dict(
            batch_number=number, public_input="0x" + fixed_hex(job["public_input"]),
            recursion_hash="0x" + fixed_hex(release["recursion_hash"]),
            qualification_sha256=fixed_hex(args.qualification_sha256),
            manifest_sha256=fixed_hex(args.manifest_sha256),
            proof_sha256=hashlib.sha256(proof).hexdigest(),
        )
        with (result / "receipt.json").open("x") as f:
            json.dump(receipt, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        # The exporter syncs the proof. Publish both files in a single directory rename.
        sync_dir(result)
        if not current():
            return
        if os.path.lexists(output):
            raise FileExistsError(f"output already exists: {output}")
        result.rename(output)
        sync_dir(output.parent)


def pick(args):
    process = None

    def prove(cli, stage, number, mode, env):
        nonlocal process
        if process is None:
            # The CLI loads the pinned guest before acknowledging the first proof.
            process = subprocess.Popen([
                cli, "prove-batch", "--stream", "--bin", str(stage / "app.bin"),
                "--text", str(stage / "app.text"), "--input-type", "prover-input-json",
                "--target", "recursion-unified", "--soundness-mode", mode, "--backend", args.backend,
            ], cwd=stage.parent, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        process.stdin.write((json.dumps([number, str(stage)]) + "\n").encode())
        process.stdin.flush()
        for line in process.stdout:
            if line.startswith(b"proof-ready"):
                if line != f"proof-ready {number}\n".encode():
                    raise ValueError("unexpected proof acknowledgement")
                return
            print(line.decode(errors="replace"), end="")
        raise ValueError(f"prover exited before acknowledging batch {number}")

    def abort():
        nonlocal process
        if process is not None:
            process.kill()
            process.communicate()
            process = None

    def run_claim(task, current):
        try:
            run(task, current, prove)
        except BaseException:
            # A replacement can acquire this slot as soon as the callback unwinds.
            # Reap the GPU process while the claim is still exclusive.
            abort()
            raise

    try:
        # Refill from new snapshots, but never keep an unbounded GPU session
        # under sustained load. An empty queue should not start a prover.
        remaining = MAX_WINDOW
        idle = 0
        while remaining:
            claimed = pick_jobs(args, run_claim, remaining)
            if claimed:
                remaining -= claimed
                idle = 0
            elif process is None or idle >= IDLE_SECONDS or process.poll() is not None:
                break
            else:
                time.sleep(1)
                idle += 1
        if process is not None:
            # Bound shutdown after the last acknowledgement, never the proof itself.
            try:
                process.communicate(timeout=SHUTDOWN_SECONDS)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
    except BaseException:
        abort()
        raise
    if process is not None and process.returncode:
        raise subprocess.CalledProcessError(process.returncode, process.args)


def pick_jobs(args, run_claim, limit):
    qualification = fixed_hex(args.qualification_sha256)
    active = args.pick / "active"
    try:
        generation = active.read_text("ascii")
        if not re.fullmatch(r"\.active-[A-Za-z0-9]+", generation):
            raise ValueError("invalid server queue generation")
        directory = args.pick / generation
        # A manifest can be unchanged across releases. Only claim work the live
        # publisher will discover under our independently approved digest.
        with (directory / ".live").open("rb") as live:
            try:
                fcntl.flock(live, fcntl.LOCK_SH | fcntl.LOCK_NB)
                return 0
            except BlockingIOError:
                publisher = live.read(65)
        if active.read_text("ascii") != generation:
            return 0
        if not re.fullmatch(rb"[0-9a-f]{64}", publisher):
            raise ValueError("missing or invalid publisher qualification SHA-256, upgrade Server before pickup")
        if publisher.decode("ascii") != qualification:
            raise ValueError(f"qualification mismatch: publisher {publisher.decode('ascii')}, worker {qualification}")
        markers = [p for p in directory.iterdir() if not p.name.startswith(".")]
    except FileNotFoundError:
        return 0
    pending = []
    for marker in markers:
        match = re.fullmatch(r"0x[0-9a-f]{64}-[0-9]+-0x[0-9a-fA-F]{40}-([0-9]+)-0x[0-9a-f]{64}", marker.name)
        if not match:
            raise ValueError("invalid active job name")
        pending.append((int(match[1]), marker))
    claimed = 0
    for batch, marker in sorted(pending)[:MAX_WINDOW]:
        try:
            digest = marker.read_text("ascii")
        except FileNotFoundError:
            continue
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid job manifest digest")
        output = args.output / f"{qualification}-{digest}"

        def current():
            try:
                # A crashed node leaves its last marker files behind.
                with (marker.parent / ".live").open("rb") as live:
                    try:
                        fcntl.flock(live, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    except BlockingIOError:
                        return active.read_text("ascii") == generation and marker.read_text("ascii") == digest
                    return False
            except FileNotFoundError:
                return False

        # Reuse lock files across successive windows. Exit releases the claim.
        with (args.output / f".slot-{batch % MAX_WINDOW}").open("ab") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            if os.path.lexists(output) or not current():
                continue
            task = argparse.Namespace(**vars(args))
            task.qualification_sha256 = qualification
            task.job, task.manifest_sha256, task.output = args.pick / marker.name, digest, output
            run_claim(task, current)
            claimed += 1
            if claimed == limit:
                break
    return claimed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--job", type=Path)
    source.add_argument("--pick", type=Path, metavar="SERVER_SPOOL",
                        help="Poll a trusted active job window. --output is a shared directory.")
    parser.add_argument("--manifest-sha256")
    for name in ("qualification", "guest-bin", "guest-text", "trusted-params", "cli", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--qualification-sha256", required=True)
    parser.add_argument("--cli-sha256", required=True, help="Approved SHA-256 of the release CLI for this platform")
    parser.add_argument("--artifact", type=Path, help="Verify an existing proof.zlib for --job")
    parser.add_argument("--artifact-sha256")
    parser.add_argument("--backend", choices=("cpu", "gpu"), default="gpu")
    args = parser.parse_args()
    if (args.job is None) != (args.manifest_sha256 is None):
        parser.error("--manifest-sha256 is required with --job only")
    if (args.artifact is None) != (args.artifact_sha256 is None) or (args.artifact and args.pick):
        parser.error("--artifact and --artifact-sha256 require each other and --job")
    try:
        # Stage the operator's binary once, even across idle windows and prover restarts.
        with tempfile.TemporaryDirectory(prefix="v33-cli-") as runtime:
            cli = Path(runtime) / "cli"
            snapshot(args.cli, cli, args.cli_sha256)
            cli.chmod(0o500)
            args.cli = cli
            if args.job:
                run(args)
            else:
                while True:
                    pick(args)
                    time.sleep(1)
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"v33 worker: {error}\n")


if __name__ == "__main__":
    def terminate(signum, _frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    main()
