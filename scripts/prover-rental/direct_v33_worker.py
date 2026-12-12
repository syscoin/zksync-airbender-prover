#!/usr/bin/env python3
"""Prove sealed direct-v33 jobs and publish their raw NEVM wrap calldata."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

MAX_WINDOW = 256
RC1_PROFILE = "compact64-wrap22-32-21-benchmark"
RC1_EXPORT_FLAGS = ("--wrap22-benchmark", "--compact64-benchmark", "--pow32-21-benchmark")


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
    if release["schema"] != "syscoin-direct-gkr-genesis-v1":
        raise ValueError("unknown Era qualification schema")
    if type(release.get("unrolled_prefix")) is not int or release["unrolled_prefix"] != 0:
        raise ValueError("expected the zero-unrolled NEVM recursion profile")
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
        or release["soundness_mode"] != "pessimistic-conjecture"
    ):
        raise ValueError("server job differs from approved release domain")
    fixed_hex(job["public_input"])
    fixed_hex(release["recursion_hash"])
    for key, size in (("diamond", 20), ("adapter", 20), ("adapter_code_hash", 32),
                      ("verification_key_hash", 32)):
        if int(fixed_hex(job[key], size), 16) == 0:
            raise ValueError(f"missing deployment pin: {key}")
    return number


def check_cli(cli, backend, flags, stage):
    subprocess.run([cli, "check-nevm-profile", "--backend", backend, *flags], cwd=stage, check=True)


def run(args, current=lambda: True):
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
        expected = RC1_PROFILE if args.rc1_benchmark else "release"
        if release.get("proof_profile", "release") != expected:
            raise ValueError("worker and qualification proof profiles differ")
        for source, filename, digest in (
            (args.job / "prover-input.json", "witness.json", job["worker_json_sha256"]),
            (args.guest_bin, "app.bin", release["guest_bin_sha256"]),
            (args.guest_text, "app.text", release["guest_text_sha256"]),
            (args.trusted_params, "params.json", release["trusted_params_sha256"]),
        ):
            snapshot(source, stage / filename, digest)
        flags = RC1_EXPORT_FLAGS if args.rc1_benchmark else ()
        check_cli(cli, args.backend, flags, stage)
        # A sealed job must use the schedule compiled into the matching binary.
        env = os.environ.copy()
        env.pop("AB_PESSIMISTIC_L1_WHIR_SCHEDULE", None)
        guest = ["--bin", "app.bin", "--text", "app.text"]
        if not current():
            return
        # Automatic recursion can select a different identity for larger batches.
        subprocess.run([
            cli, "prove", *guest, "--target", "l1", "--backend", args.backend,
            "--soundness-mode", release["soundness_mode"], "--batch-id", str(number),
            "--input-type", "prover-input-json", "--input-file", "witness.json",
            "--output-dir", ".", "--output-file", "proof.zlib",
        ], cwd=stage, check=True, env=dict(env, RECURSION_UNROLLED_LAYERS="0"))
        subprocess.run([
            cli, "export-nevm-proof", *guest, "--proof", "proof.zlib",
            "--expected-statement", job["public_input"], "--expected-recursion",
            release["recursion_hash"], "--trusted-params", "params.json", "--output", "wrap.bin",
            *flags,
        ], cwd=stage, check=True, env=env)
        wrap = stage / "wrap.bin"
        with wrap.open("rb") as stream:
            if not os.fstat(stream.fileno()).st_size:
                raise ValueError("export produced empty wrap calldata")
            os.fsync(stream.fileno())
        if not current():
            return
        # A competing worker can win publication between the initial check and this link.
        os.link(wrap, output)
        directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def pick(args):
    active = args.pick / "active"
    try:
        generation = active.read_text("ascii")
        if not re.fullmatch(r"\.active-[A-Za-z0-9]+", generation):
            raise ValueError("invalid server queue generation")
        markers = [p for p in (args.pick / generation).iterdir() if not p.name.startswith(".")]
    except FileNotFoundError:
        return
    qualification = fixed_hex(args.qualification_sha256)
    pending = []
    for marker in markers:
        match = re.fullmatch(r"0x[0-9a-f]{64}-[0-9]+-0x[0-9a-fA-F]{40}-([0-9]+)-0x[0-9a-f]{64}", marker.name)
        if not match:
            raise ValueError("invalid active job name")
        pending.append((int(match[1]), marker))
    for batch, marker in sorted(pending)[:MAX_WINDOW]:
        try:
            digest = marker.read_text("ascii")
        except FileNotFoundError:
            continue
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid job manifest digest")
        output = args.output / f"{qualification}-{digest}.bin"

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
            task.job, task.manifest_sha256, task.output = args.pick / marker.name, digest, output
            run(task, current)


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
    parser.add_argument("--rc1-benchmark", action="store_true",
                        help="Offline Compact64 wrap22 32/21 qualification only")
    parser.add_argument("--backend", choices=("cpu", "gpu"), default="gpu")
    args = parser.parse_args()
    if (args.job is None) != (args.manifest_sha256 is None):
        parser.error("--manifest-sha256 is required with --job only")
    try:
        if args.job:
            run(args)
        else:
            while True:
                pick(args)
                time.sleep(1)
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"v33 worker: {error}\n")


if __name__ == "__main__":
    main()
