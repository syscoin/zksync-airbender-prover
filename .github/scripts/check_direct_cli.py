#!/usr/bin/env python3
"""Exercise the direct 5757 worker preflight against the selected CPU CLI."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
PROFILE_SHA256 = "f0fd462b7b34f013edd5ccdad4e7ad92728de6fb787be8e7627dbd97a83766e2"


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
    args = parser.parse_args()
    profile = checked_json(args.profile, PROFILE_SHA256)
    revision = subprocess.check_output(
        ["git", "-C", args.airbender, "rev-parse", "HEAD"], text=True
    ).strip()
    if revision != profile["airbender"]:
        raise SystemExit("Airbender checkout differs from the 5757 profile")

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
