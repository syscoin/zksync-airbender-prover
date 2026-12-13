#!/usr/bin/env python3
"""Benchmark three complete, independently approved v33 GPU proving profiles on Linux."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from direct_v33_worker import fixed_hex, snapshot

RC1_EXPORT_FLAGS = ("--wrap22-benchmark", "--compact64-benchmark", "--pow32-21-benchmark")
POW_PLAN_SCHEMA = "direct-v33-compact64-pow-qualification-v1"

VERIFIER_PROFILES = {
    "7-37": "legacy37", "10-37": "compact37", "10-64": "compact64",
    "10-37-wrap22": "compact37_wrap22", "10-64-wrap22": "compact64_wrap22",
    "10-64-pow32-21-wrap22": "compact64_pow32_21_wrap22",
}
PLAN_PROFILES = {
    POW_PLAN_SCHEMA: ("10-64-wrap22", "10-64-pow32-21-wrap22"),
    "direct-v33-full-gpu-v1": ("7-37", "10-37", "10-64"),
    "direct-v33-wrap22-qualification-v1": ("7-37", "10-37-wrap22", "10-64-wrap22"),
}
EXPORT_FLAGS = {
    "7-37": (), "10-37": (), "10-64": ("--compact64-benchmark",),
    "10-37-wrap22": ("--wrap22-benchmark",),
    "10-64-wrap22": ("--wrap22-benchmark", "--compact64-benchmark"),
    "10-64-pow32-21-wrap22": RC1_EXPORT_FLAGS,
}
TIMING = re.compile(
    r"proving stages took (\d+) ms \(base (\d+) ms, unrolled (\[[\d, ]*\]) ms, "
    r"unified (\[[\d, ]*\]) ms, compression (\[[\d, ]*\]) ms, wrap Some\((\d+)\) ms\)"
)


def check_cli(cli, backend, flags, stage):
    subprocess.run([cli, "check-nevm-profile", "--backend", backend, *flags], cwd=stage, check=True)


def stage_asset(root, spec, target, executable=False):
    snapshot(root / spec["path"], target, spec["sha256"])
    if executable:
        target.chmod(0o500)


def stage_profile(root, spec, stage):
    source = root / spec["source_checkout"]
    revision = spec["source_commit"]
    if not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("expected a full source commit")
    git = ["git", "-C", str(source)]
    head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    dirty = subprocess.check_output([*git, "status", "--porcelain", "--untracked-files=no"])
    if head != revision or dirty:
        raise ValueError("Airbender source checkout differs from the approved commit")
    fixed_hex(spec["recursion"])
    stage_asset(root, spec["cli"], stage / "cli", executable=True)
    stage_asset(root, spec["trusted_params"], stage / "trusted.json")
    stage_asset(root, spec["outer_verifier"], stage / "outer-verifier", executable=True)


def run_timed(cmd, log, env):
    with log.open("xb") as out:
        start = time.monotonic()
        with subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, env=env) as child:
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            elapsed = time.monotonic() - start
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, cmd)
    return elapsed, usage.ru_maxrss


def stage_times(log):
    with log.open(errors="replace") as stream:
        matches = [m.groups() for line in stream if (m := TIMING.search(line))]
    if len(matches) != 1:
        raise ValueError("missing or ambiguous full L1 stage timings")
    total, base, unrolled, unified, compression, wrap = matches[0]
    times = dict(base=int(base), unrolled=json.loads(unrolled), unified=json.loads(unified),
                 compression=json.loads(compression), wrap=int(wrap))
    if sum([times["base"], *times["unrolled"], *times["unified"], *times["compression"],
            times["wrap"]]) != int(total):
        raise ValueError("stage times differ from the reported total")
    return dict(**times, total=int(total))


def prove_gpu(cmd, out, uuid, env):
    csv = out / "vram.csv"
    with csv.open("xb") as stream:
        with subprocess.Popen(["nvidia-smi", "-i", uuid, "--query-gpu=uuid,memory.used",
                               "--format=csv,noheader,nounits", "-lms", "50"], stdout=stream) as sampler:
            try:
                wall, rss = run_timed(cmd, out / "prove.log", env)
                if sampler.poll() is not None:
                    raise ValueError("GPU telemetry stopped during proving")
            finally:
                sampler.terminate()
    samples = []
    for row in csv.read_text().splitlines():
        card, value = (part.strip() for part in row.split(","))
        if card != uuid:
            raise ValueError("GPU telemetry came from a different device")
        samples.append(int(value))
    if not samples:
        raise ValueError("no GPU memory samples")
    return dict(prove_wall_seconds=wall, prove_max_rss_kib=rss, device_sample_peak_mib=max(samples),
                sample_count=len(samples), gpu_uuid=uuid, stage_ms=stage_times(out / "prove.log"))


def verify_outer(verifier, profile, raw, statement, recursion, out):
    # A successful call must also reject a mismatched statement and modified proof bytes.
    # Artifact provenance still comes from the independently approved verifier digest.
    cmd = [str(verifier), VERIFIER_PROFILES[profile]]
    tampered = verifier.parent / "negative-control.bin"
    payload = raw.read_bytes()
    if not payload:
        raise ValueError("empty raw wrap")
    tampered.write_bytes(payload[:len(payload) // 2])
    wrong_statement = "0x" + (int(fixed_hex(statement), 16) ^ 1).to_bytes(32, "big").hex()
    wrong_recursion = "0x" + (int(fixed_hex(recursion), 16) ^ 1).to_bytes(32, "big").hex()
    with (out / "outer-verify.log").open("xb") as log:
        for proof, expected, identity, valid in ((raw, statement, recursion, True),
                                                 (raw, wrong_statement, recursion, False),
                                                 (raw, statement, wrong_recursion, False),
                                                 (tampered, statement, recursion, False)):
            result = subprocess.run([*cmd, str(proof), expected, identity], stdout=log,
                                    stderr=subprocess.STDOUT, check=False)
            if (valid and result.returncode != 0) or (not valid and result.returncode != 1):
                raise ValueError("outer verifier failed qualification or its negative controls")
    if raw.read_bytes() != payload:
        raise ValueError("verifier modified the raw proof")
    return len(payload)


def measure(name, spec, root, common, out, statement, batch, uuid, preset):
    out.mkdir()
    with tempfile.TemporaryDirectory(prefix=".profile-", dir=out) as folder:
        stage = Path(folder)
        stage_profile(root, spec, stage)
        cli = str(stage / "cli")
        guest = ["--bin", str(common / "app.bin"), "--text", str(common / "app.text")]
        env = os.environ.copy()
        env.update(CUDA_VISIBLE_DEVICES=uuid, RUST_LOG="info",
                   RUST_MIN_STACK=env.get("RUST_MIN_STACK", "1073741824"))
        env.pop("AB_PESSIMISTIC_L1_WHIR_SCHEDULE", None)
        cmd = [cli, "prove", "--target", "l1", "--backend", "gpu", "--gpu-memory-preset", preset,
               "--soundness-mode", "pessimistic-conjecture", "--input-type", "prover-input-json",
               "--input-file", str(common / "witness.json"), "--batch-id", str(batch), *guest,
               "--output-dir", str(stage), "--output-file", "l1.zlib"]
        metrics = prove_gpu(cmd, out, uuid, env)
        raw = stage / "wrap.bin"
        export = [cli, "export-nevm-proof", "--proof", str(stage / "l1.zlib"), *guest,
                  "--expected-statement", statement, "--expected-recursion", spec["recursion"],
                  "--trusted-params", str(stage / "trusted.json"), "--output", str(raw)]
        export.extend(EXPORT_FLAGS[name])
        with (out / "export.log").open("xb") as log:
            subprocess.run(export, stdout=log, stderr=subprocess.STDOUT, env=env, check=True)
        metrics["raw_proof_bytes"] = verify_outer(stage / "outer-verifier", name, raw, statement,
                                                  spec["recursion"], out)
        metrics["raw_proof_sha256"] = hashlib.sha256(raw.read_bytes()).hexdigest()
        os.link(raw, out / "wrap.bin")
    return dict(**metrics, profile=name, source_commit=spec["source_commit"],
                cli_sha256=spec["cli"]["sha256"], outer_verifier_sha256=spec["outer_verifier"]["sha256"],
                trusted_params_sha256=spec["trusted_params"]["sha256"], recursion=spec["recursion"])


def selected_profiles(plan, requested):
    profiles = PLAN_PROFILES.get(plan["schema"])
    if profiles is None or set(plan["profiles"]) != set(profiles):
        raise ValueError("expected the approved profiles for the plan schema")
    if requested == "all":
        return profiles
    if requested not in profiles:
        raise ValueError(f"profile {requested} is outside the approved plan")
    return (requested,)


def validate_profile_pins(plan, root, out):
    specs = plan["profiles"]
    for key in ("cli", "outer_verifier"):
        if len({fixed_hex(p[key]["sha256"]) for p in specs.values()}) != len(specs):
            raise ValueError(f"each profile requires its own approved {key} executable")
    if plan["schema"] == POW_PLAN_SCHEMA:
        if len({fixed_hex(p["recursion"]) for p in specs.values()}) != 1 or len({
            fixed_hex(p["trusted_params"]["sha256"]) for p in specs.values()
        }) != 1:
            raise ValueError("the outer PoW comparison requires matching inner recursion and trusted parameters")
        # The comparator is part of the approved pair even for single-lane invocations.
        for name, spec in specs.items():
            with tempfile.TemporaryDirectory(prefix=".check-profile-", dir=out) as folder:
                stage = Path(folder)
                stage_profile(root, spec, stage)
                check_cli(str(stage / "cli"), "gpu", EXPORT_FLAGS[name], stage)


def run(args):
    if not sys.platform.startswith("linux"):
        raise ValueError("use a Linux CUDA host")
    out = args.output.absolute()
    out.mkdir(mode=0o700)
    root = args.plan.absolute().parent
    snapshot(args.plan, out / "plan.json", args.plan_sha256)
    plan = json.loads((out / "plan.json").read_bytes())
    profiles = selected_profiles(plan, args.profile)
    fixed_hex(plan["expected_statement"])
    if type(plan["batch"]) is not int or not 0 < plan["batch"] < 2**64:
        raise ValueError("invalid batch number")
    if not re.fullmatch(r"GPU-[\da-fA-F]{8}(?:-[\da-fA-F]{4}){3}-[\da-fA-F]{12}", args.gpu_uuid):
        raise ValueError("expected one physical GPU UUID")
    validate_profile_pins(plan, root, out)
    with tempfile.TemporaryDirectory(prefix=".common-", dir=out) as folder:
        common = Path(folder)
        for key, filename in (("guest_bin", "app.bin"), ("guest_text", "app.text"), ("witness", "witness.json")):
            stage_asset(root, plan[key], common / filename)
            (common / filename).chmod(0o400)
        results = []
        for name in profiles:
            metrics = measure(name, plan["profiles"][name], root, common, out / name,
                              plan["expected_statement"], plan["batch"], args.gpu_uuid, args.gpu_memory_preset)
            for key, filename in (("guest_bin", "app.bin"), ("guest_text", "app.text"), ("witness", "witness.json")):
                with (common / filename).open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                if digest != fixed_hex(plan[key]["sha256"]):
                    raise ValueError("common benchmark input changed during execution")
            metrics.update(witness_sha256=plan["witness"]["sha256"], expected_statement=plan["expected_statement"],
                           plan_sha256=args.plan_sha256, gpu_memory_preset=args.gpu_memory_preset)
            results.append(metrics)
            (out / name / "result.json").write_text(json.dumps(metrics, indent=2) + "\n")
    (out / "results.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--gpu-uuid", required=True)
    parser.add_argument("--profile", choices=("all", *VERIFIER_PROFILES), default="all")
    parser.add_argument("--gpu-memory-preset", default="30gib")
    try:
        run(parser.parse_args())
    except (TypeError, KeyError, ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"full GPU benchmark: {error}\n")
