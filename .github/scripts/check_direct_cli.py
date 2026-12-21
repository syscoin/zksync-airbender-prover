#!/usr/bin/env python3
"""Exercise the direct 5757 worker preflight against the selected CPU CLI."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[2]
PROFILE_SHA256 = "701d60562c8984b1d8fc64fdfee965e5931d4ec7496267928ec83f77d272cff9"


def checked_json(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"Unexpected SHA-256 for {path}")
    return json.loads(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("airbender", type=Path)
    parser.add_argument("profile", type=Path)
    parser.add_argument("cli", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("core", type=Path)
    args = parser.parse_args()
    profile = checked_json(args.profile, PROFILE_SHA256)
    revision = subprocess.check_output(
        ["git", "-C", args.airbender, "rev-parse", "HEAD"], text=True
    ).strip()
    if revision != profile["airbender"]:
        raise SystemExit("Airbender checkout differs from the 5757 profile")

    if subprocess.run(["git", "-C", args.airbender, "diff", "--quiet", "HEAD", "--"]).returncode:
        raise SystemExit("Airbender checkout has uncommitted source changes")

    # Keep the CLI and native reader on the same programs even for a host-only change.
    manifest = tomllib.loads(args.manifest.read_text())
    worker = manifest["worker"]
    reader = tomllib.loads(args.core.read_text())["dependencies"]["full_statement_verifier"]
    if worker["revision"] != revision or reader["rev"] != revision:
        raise SystemExit("zkOS or Core selects a different Airbender revision")
    if reader["git"] != "https://github.com/syscoin/zksync-airbender.git":
        raise SystemExit("Unexpected Core verifier source")
    tree = subprocess.check_output(
        ["git", "-C", args.airbender, "rev-parse", "HEAD:tools/gkr_verifier/full_statement_verifiers"],
        text=True,
    ).strip()
    if tree != worker["full_statement_verifiers_git_tree"]:
        raise SystemExit("Airbender verifier programs differ from the zkOS manifest")
    if (
        manifest["l2_chain_id"] != profile["edge_chain_id"]
        or manifest["settlement_chain_id"] != profile["settlement_chain_id"]
        or manifest["da_scheme"] != profile["da_commitment_scheme"]
        or "0x" + manifest["bootloader_marker_slot"] != profile["bootloader_marker_slot"]
        or "0x" + manifest["bootloader_marker_value"] != profile["bootloader_marker"]
        or manifest["guest_source"] != profile["os"]
        or manifest["artifacts"]["app.bin"] != profile["guest_bin_sha256"]
        or manifest["artifacts"]["app.text"] != profile["guest_text_sha256"]
        or worker["proof_profile"] != profile["proof_profile"]
        or worker["soundness_mode"] != profile["soundness_mode"]
        or worker["unrolled_prefix_layers"] != profile["unrolled_prefix"]
        or worker["trusted_params_sha256"] != profile["trusted_params_sha256"]
        or "0x" + worker["program_hash"] != profile["worker_program_hash"]
        or "0x" + worker["recursion_hash"] != profile["recursion_hash"]
    ):
        raise SystemExit("zkOS guest or worker identity differs from the Era profile")

    trusted = ROOT / ".github/tests/fixtures/direct-5757.json"
    params = checked_json(trusted, profile["trusted_params_sha256"])
    if "0x" + bytes(params["program_hash"]).hex() != profile["worker_program_hash"]:
        raise SystemExit("Unexpected direct worker program")

    # Run away from the checkout so a non-portable build cannot fall back to local files.
    cli = args.cli.resolve(strict=True)
    os.environ.pop("FSV_DIR", None)
    with tempfile.TemporaryDirectory() as cwd:
        for command in ("prove", "prove-batch", "export-native-proof"):
            help_text = subprocess.check_output([cli, command, "--help"], cwd=cwd, text=True)
            if command == "prove-batch" and "--stream" not in help_text:
                raise SystemExit("Missing streaming pickup")
        check = [
            cli, "check-native-profile", "--backend", "cpu",
            "--trusted-params", trusted, "--expected-recursion",
        ]
        subprocess.run([*check, profile["recursion_hash"]], cwd=cwd, check=True)
        # A CLI which ignores the requested identity would pass the positive case too.
        other = subprocess.run(
            [*check, "0x" + "00" * 32], cwd=cwd, capture_output=True, text=True
        )
        if other.returncode == 0 or "native recursion identity differs" not in other.stderr:
            raise SystemExit(f"Expected a recursion identity mismatch, got {other.stderr}")
    print(f"5757 direct CPU preflight passed at {revision} for {profile['recursion_hash']}")


if __name__ == "__main__":
    main()
