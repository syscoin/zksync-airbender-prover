# Compare full direct-v33 GPU proving

On a dedicated Linux CUDA host with Python 3.11 or later, use the same physical
GPU, memory preset, batch number, witness, statement and guest for every profile.
The four priced payments from server PR #429 are one reproducible workload.
Their worker JSON SHA-256 is
`4674369bb2a803159f9a85324d1c9dc7c6c20ccededc58fa14fe0444b5a8385c`
and expected statement is
`0xb6a0e47cbd81124a86afa9b343b18a158e11c1c0a2c86a1def4cce1f67e1bab4`.
Obtain all release and benchmark pins independently before starting.
[Payment fixture](https://github.com/syscoin/zksync-os-server/pull/429) ·
[Composed ten-round profiles](https://github.com/syscoin/zksync-airbender/pull/22)

```sh
python3 scripts/prover-rental/bench_direct_v33.py \
  --plan /bench/payment-profiles.json --plan-sha256 "$APPROVED_PLAN_SHA256" \
  --gpu-uuid "$GPU_UUID" --gpu-memory-preset 30gib --output /bench/run1
```

The default runs 7 inner rounds / 37 outer openings, 10/37, then 10/64, each
from the original witness using one full `prove --target l1 --backend gpu`
invocation. To control run order, repeat with `--profile 10-64`, `--profile 10-37`
or `--profile 7-37` and a fresh output directory for each. Compare runs with the
same approved plan, GPU UUID and memory preset.

The approved JSON plan has schema `direct-v33-full-gpu-v1`, a numeric `batch`,
`expected_statement`, and three shared file specifications named `witness`,
`guest_bin`, and `guest_text`. Each file specification contains `path` relative to
the plan or an absolute path, and the file's `sha256`. The `profiles` object must
have exactly the keys `7-37`, `10-37` and `10-64`. Each value contains:

- `source_checkout` and `source_commit` for the exact Airbender source
- `cli`, `trusted_params` and `outer_verifier` file specifications
- `recursion` for the release's expected 32-byte recursion identity

The plan approver authenticates the mapping from each executable to its source
revision and build flags. The runner checks the binary hash and tracked checkout
contents. It does not reconstruct the binary. The Compact64 build must support
`export-nevm-proof --compact64-benchmark`.

Supply a self-contained, independently reviewed **real outer verifier** for each
profile, with its generated setup and verifier contracts embedded or checked
internally against immutable pins. Its arguments are `legacy37|compact37|compact64`,
raw wrap path, expected statement and expected recursion. The adapter must verify
the raw calldata using that profile's regenerated verifier and authenticate both
public words. Exit 0 means valid, 1 means invalid, and any other status means an
execution failure. The runner requires acceptance of the actual wrap and
rejection of a wrong statement, a wrong recursion identity and a truncated wrap. Executable pinning and these
controls supplement independent verifier review. Provision the exact verifier
before running. No default verifier or candidate release is selected.

Each profile writes its prover/export/verifier logs, device samples, verified
wrap and result JSON. The JSON records prover wall time, Linux child maximum RSS
in KiB, each stage reported by the prover, peak sampled device-wide memory in
MiB, GPU UUID, approved hashes and raw proof length. GPU samples are taken at
50 ms intervals and include other GPU users. The timer covers the full prover
invocation including initialization and artifact serialization. Export and
independent outer verification are outside that timer. A failed verification
produces no accepted result for that profile. The harness does not broadcast or
change any release settings.
