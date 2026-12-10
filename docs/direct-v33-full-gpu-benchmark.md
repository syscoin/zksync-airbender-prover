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

## Classical security of the measured profiles

The GPU benchmark measures honest proving. On Airbender `f5592ffb`, Compact64's 64 outer queries split as 19, 17, 12, 9 and 7. The older V33 wrapper used 37, split as 11, 10, 7, 5 and 4. The value 30 in the older wrapper is the proof-of-work setting in bits on its last three query stages.

| Outer WHIR profile | Total queries | Merkle digest | Weakest query check | Batching | Weakest fold |
| --- | ---: | ---: | ---: | ---: | ---: |
| Compact64, 2²¹ rows, pack eight | 64 | 32 bytes | 101 bits | 97 bits | 80 bits |
| Compact64, 2²² rows, pack four | 64 | 32 bytes | 101 bits | 96 bits | 80 bits |
| Ethproofs, 2²² rows, pack eight | 96 | 25 bytes | ≥100 bits | ≥100 bits | ≥100 bits |

All three rows use the classical WHIR component analysis in ethereum/soundcalc at `2af5e7d`, Johnson multiplicity 3 and the conservative Proth120 challenge denominator 2¹²⁸/37. The two Compact64 geometries have 14 and 27 packed columns respectively. Changing the per-stage decoding regime raised the weakest Compact64 outer bound to 86 bits in a search over unique decoding and Johnson multiplicities 1 through 64. This measures the reach of that analysis. It does not give an attack cost. Both the repeated and terminal inner compression stages on the compact path retain conjectural schedules. A whole-proof security estimate needs the inner chain, GKR binding and Fiat–Shamir composition. A quantum estimate also needs a quantum random-oracle analysis. [Airbender profiles](https://github.com/syscoin/zksync-airbender/blob/f5592ffb0c9cb73266cefa2cd3b3f78f354ab4b2/prover/src/gkr/prover_config/example_configs/special_configs.rs) · [Pinned Ethproofs calculator](https://github.com/syscoin/zksync-airbender/blob/f5592ffb0c9cb73266cefa2cd3b3f78f354ab4b2/prover/src/gkr/prover_config/example_configs/soundcalc/l1_wrap.py) · [Source review](https://github.com/syscoin/zksync-airbender/pull/22#issuecomment-7603471077)

The checked-in merged-layout fixtures encode 64,451 bytes for the original Compact wrap and 117,406 bytes for Ethproofs. Ethproofs includes 2,792 digests of 25 bytes. With the same layout and 32-byte hashes, the corresponding size would be 136,950 bytes before transaction framing. The original 109,933-byte Compact64 size estimate used the 2²¹-row geometry. Packing four columns at 2²² rows adds 400 bytes per base opening, plus the independent change in GKR data. [Calldata fixtures](https://github.com/syscoin/zksync-airbender/tree/f5592ffb0c9cb73266cefa2cd3b3f78f354ab4b2/verifier_evm/debug_data)

A four-stage research schedule reaches 100–105 classical bits per outer WHIR component in the same calculator for both the true field size and the conservative sampling denominator. It uses 2²² rows, pack four, 27 columns, cap eight, full-width Keccak and one out-of-domain sample per intermediate oracle. The level-9 split encoding calculates to 133,755 raw bytes, 2,683 above 128 KiB before transaction framing. This schedule has no measured GPU proving time. Changing the schedule requires regenerating and requalifying the settlement verifier.

| Parameter | Base | Stage 2 | Stage 3 | Stage 4 |
| --- | ---: | ---: | ---: | ---: |
| Fold log₂ | 1 | 5 | 6 | 6 |
| LDE log₂ | 8 | 9 | 10 | 11 |
| Queries | 19 | 18 | 14 | 13 |
| Johnson multiplicity | 2 | 1 | 5 | 4 |
| Query work, bits | 31 | 30 | 32 | 31 |
| Fold work per substep, bits | 27 | 25 | 31 | 26 |
| OOD work, bits | — | 10 | 10 | 4 |

Batching uses 32 bits of work. The nominal total is 27,548,190,736 nonce trials across these outer stages. This arithmetic cannot predict wall time. The measured configurations continue to use the schedules selected by their respective builds.

The current split verifier layout uses a 21,427-byte GKR prefix for 2²² rows with a 32-byte digest and cap eight. The schedules below retain 2²² rows, four-column packing, full Keccak-256 and fold logs 1, 4, 4, 4, 5. Both research alternatives scored 100–104 classical bits per **outer** WHIR term under both field denominators. The size calculation accounts for the separate memory and setup leaf field runs and the level-9 authenticated setup frontier. The GPU comparison uses the original 64-opening schedule.

| Outer profile | Query counts by stage | Raw bytes | Space under 128 KiB before framing | Nominal nonce trials |
| --- | --- | ---: | ---: | ---: |
| Compact64, measured private payment batch | 19, 17, 12, 9, 7 | 118,642 | 12,430 | 31,686,656,000 |
| 67-opening research schedule | 19, 16, 12, 10, 10 | 120,182 calculated | 10,890 | 65,699,583,264 |
| 72-opening research schedule | 19, 17, 13, 12, 11 | 123,834 calculated | 7,238 | 13,186,894,408 |

The 72-opening schedule keeps the base LDE log at eight and changes the intermediate logs to 9, 12, 13 and 14. Its shorter late paths allow more sampled openings within the byte limit. Lower required work at several stages reduces the nominal nonce trials to 42% of Compact64. Wall time, final transaction size and settlement verification remain unmeasured for both research schedules.

Reproduce the per-term values with a clean Airbender checkout at `f5592ffb` and ethereum/soundcalc at `2af5e7d`.

```sh
PYTHONPATH=/path/to/soundcalc python3 scripts/prover-rental/check_compact64_whir.py /path/to/airbender
```

## Compare the four-way packed 2²²-row wraps

Use schema `direct-v33-wrap22-qualification-v1` with exactly three profile keys:
`7-37`, `10-37-wrap22` and `10-64-wrap22`. The baseline retains its 2²¹-row
wrap. Both ten-round candidates use a 2²²-row wrap and four logical columns per
physical column (`physical_packing_log2=2`). Supply a separately pinned CLI and
outer verifier for each profile. The corresponding verifier arguments are
`legacy37`, `compact37_wrap22` and `compact64_wrap22`. The runner passes
`--wrap22-benchmark` to both candidate exporters and `--compact64-benchmark`
to the 64-opening exporter.

Run one profile at a time with its exact runtime FSV directory, CUDA library
directory and verifier package paths configured. Use the same normal-payment
inputs, independent statement, GPU UUID and memory preset for each invocation.

```sh
python3 scripts/prover-rental/bench_direct_v33.py \
  --plan /bench/wrap22-plan.json --plan-sha256 "$APPROVED_PLAN_SHA256" \
  --profile 10-37-wrap22 --gpu-uuid "$GPU_UUID" --gpu-memory-preset 21gib \
  --output /bench/wrap22-37-run1
```
