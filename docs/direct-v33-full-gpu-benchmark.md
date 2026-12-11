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

## Proving a four-payment batch on an RTX 5090

The private fixture above is one batch of four priced native PQ Frame payments on L2 31337. Each row has two separate full cold runs and a separate two-item persistent-process run. The second item reused the same witness under a new benchmark ID. Its duration runs from closing the first proof artifact to closing the second. The whole batch executes 47,008,912 guest cycles. The GPU used the `21gib` prover arena on a 32 GB RTX 5090.

| Profile | Full cold prover, seconds | Warm second proof, seconds | Cold final wrap, seconds | Peak host RSS, GiB | Peak device memory, MiB | Raw bytes | Verifier call gas |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V33 7 rounds, 37 queries, 2²¹ rows | 40.01–44.76 | 12.30 | 8.63–8.64 | 46.17 | 22,182 | 64,726 | 2,190,001 |
| V33 10 rounds, 37 queries, 2²² rows | 46.23–49.08 | 18.35 | 14.40–14.46 | 46.28 | 22,184 | 70,235 | 2,312,033 |
| V33 10 rounds, 64 queries, 2²² rows | 48.68–51.52 | 20.93 | 16.93–17.03 | 46.45 | 22,184 | 118,642 | 3,283,239 |

On matched 2²²-row geometry, widening the outer hash and changing the outer work schedule added 2.58 seconds, or 14%, to the warm proof. The comparison to 7/37 includes both the full ten-round inner hash and a larger final circuit. Cold timings include initialization and serialization. Device-wide samples include the allocated prover arena. The timings describe this private payment fixture on this card.

With both original ten-round configurations at 2²¹ rows, the wrap guest needed two chunks and the single-chunk wrap rejected it. The successful ten-round runs used 2²² rows with four-column packing, retained the original full-round wrap guest SHA-256 `5a3ba2f5ae20637e3868165273f76b6826ca415a8219d9e9137ac44aca485ca5`, and used regenerated verifier packages for that geometry. The separate [RISC-V hash optimization](https://github.com/syscoin/zksync-airbender/pull/23) reduced guest cycles by 9.4% in a CPU replay but still exceeded the 2²¹-row limit. The table uses the original guest throughout the ten-round rows.

For each candidate, all four raw outputs reproduced the same profile-specific digest. The generated split EVM verifier was deployed in a local Osaka VM, checked its setup runtime hash and returned both independently expected public words. For each ten-round profile its verifier rejected wrong public words, truncation, a changed authentication-path byte and the other profile's proof with the **same** expected public words. The gas figures measure the actual wrap subcall including the test callback, excluding calldata intrinsic gas and deployment. CUDA-vs-CPU packed claim merging and reference commitment/opening tests also passed on the same card.

| Profile | Raw proof SHA-256 | Independent verifier package SHA-256 |
| --- | --- | --- |
| 7/37 | `1856ce29089a37429fb7d0cb0a47d7cf1f089252e6098330dca777cc1b89cd0e` | `613bbd62c10b13d2fe002618bed68fe7467e66ef2986a5b8e17626981302f5d4` |
| 10/37 wrap22 | `880fda12fc547b93e40700b4be42a996a3b888dfc74840158894a8020d44cc1f` | `abbf16a94fa78c669f9746baca70fbda8426dd7a7e25aef827527da50b5f8a20` |
| 10/64 wrap22 | `ced878692baf58cfa2882da0cb9e41b70b3fdae7e24b6a81b89118ff21f1b881` | `d222e6061557000e1734cc6fbd9bb0a3ba3e7d6047171e335aac4ff955b9bf8f` |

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

## Compare Compact64 batching and external challenge work

Use schema `direct-v33-compact64-pow-qualification-v1` with exactly two keys.
The control uses 31/20 and the retuned profile uses 32/21.
Both use the 2²²-row, four-way packed, 64-opening wrap. Use the same guest,
payment witness, trusted parameters, recursion hash, GPU and memory preset.

| Plan key | Batching / external PoW bits | Verifier argument |
|---|---:|---|
| `10-64-wrap22` | 31 / 20 | `compact64_wrap22` |
| `10-64-pow32-21-wrap22` | 32 / 21 | `compact64_pow32_21_wrap22` |

Build both runtimes with `AB_V33_WRAP22_BENCH=1` and `AB_V33_COMPACT64_BENCH=1`.
Set `AB_V33_POW32_21_BENCH=1` for the second build only. Pin each CLI and
its independently generated verifier in the approved plan. Stage both profiles
even when specifying one with `--profile`. Before timing either run, the runner
checks both staged CLI digests and calls `check-nevm-profile --backend gpu` on
each build. Only the 32/21 build receives `--pow32-21-benchmark` at this step
and at export. Rebuild older CLIs that lack this command.

The measured 31/20 control used a 118,642-byte raw proof from the private
four-payment fixture. Its signed 118,757-byte EIP-1559 transaction passed
the stock sysgeth pool size check and consumed 5,154,938 gas in an in-memory
Liberty state at chain 57 block 975316. The Era adapter recorded the expected
statement. Switching its constructor to the public 5757 recursion identity made
the same signed transaction revert.

The same signed bytes also succeeded in a fresh Liberty state with the
independently generated 32/21 runtime from Airbender `2d5ebbd7`. The archived
31/20 proof already satisfies both higher nonce thresholds. Its receipt used
5,154,938 gas, emitted the matching Era verification event and recorded the
expected statement. Substituting the public 5757 recursion identity produced
status zero and left the statement unrecorded. The paired GPU comparison below
generated fresh proofs for each setting. [Airbender comparison source](https://github.com/syscoin/zksync-airbender/commit/2d5ebbd74e5e2cc45dde822a1d4067506f771035)

| 32/21 qualification artifact | SHA-256 |
|---|---|
| CUDA CLI | `04f76279ba3802d643bb0380634da818efec657c3939c90417f887c2ad81649b` |
| Independent verifier package | `e00188f0b66749267a7f9525d4662e6d813008c5779745fd6135aa651a693975` |
| Public Liberty replay archive for both profiles | `9274c4e335b7927537af36abe3694e12d05fe76a872318f8dc4cf9ab42553644` |

The public archive contains the signed transaction, proof, both verifier packages,
adapter creation code, four original receipt records and a Go replay that recovers
the sender from the signature. Its README gives the commands for the pinned
sysgeth commit. The replay runs in memory and requires no wallet or GPU.
[Download the Compact64 Liberty replay](fixtures/compact64-liberty-replay-v1.tar.gz?raw=1)

### Paired GPU comparison on private four-payment batches

Use 32/21 for the next Compact64 qualification. Over 49 four-payment batches,
it added 0.175 seconds to a 22.884-second mean warm proof and reached the same
sampled peak VRAM. The higher work thresholds raise the revised conditional
classical outer bound from 100.114 to 100.190 bits.

The RTX 5090 proved four native PQ Frame payments per batch on L2 31337 with
private settlement chain ID 31338. Varying the simulated block spacing produced
distinct statements while keeping the payment mix and guest fixed. Guest executions
spanned 47,008,912–47,008,970 cycles. Both settings used the same card, the `21gib` preset, ten inner BLAKE2s rounds, 32-byte Merkle
digests, and 64 outer queries split 19/17/12/9/7. The timed CUDA builds were
`d7275d15` (31/20) and `2d5ebbd7` (32/21). [Measurement ledger](fixtures/compact64-paired-gpu-2026-12-11.json)

Warm time runs from closing one complete proof artifact to closing the next in
the same GPU `prove-batch` process. The primary series measured each
statement twice per setting. The holdout used fresh statements and an execution order fixed
before timing, with one observation per setting. Each statement gets equal weight in
the pooled estimate. The 95% intervals resample whole statement pairs 20,000 times and describe
variation within this workload on this card.

| Warm four-payment batches | Distinct statements | Observations per setting | 31/20, s | 32/21, s | Change (95% interval) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Primary | 21 | 42 | 22.827 | 23.013 | +0.81% (-2.57% to +4.41%) |
| Holdout | 28 | 28 | 22.926 | 23.092 | +0.73% (-2.22% to +3.79%) |
| Pooled | 49 | 70 | 22.884 | 23.058 | +0.76% (-1.48% to +3.08%) |

Device-wide memory sampled every 50 ms peaked at 22,184 MiB for both settings. Peak host RSS was
46.34 and 46.33 GiB, respectively. Across 11 worker starts per setting, mean time to the first
completed proof was 42.84 and 42.65 seconds. Timings exclude export and settlement.

All 168 exported proofs were 118,642 bytes. The 98 distinct statement/profile pairs each passed
their matching Era verifier and recorded the independently derived statement on in-memory NEVM
Liberty at chain 57, block 975316. Replaying the same signed transaction with the public 5757
recursion identity reverted and left the statement unrecorded in all 98 cases. Across repeated
replays, signed type-2 transactions occupied 118,756–118,757 bytes. Each of the 98 archived
representative transactions occupied 118,757 bytes. Successful receipts used 5,149,534–5,159,135
gas at 31/20 and 5,149,534–5,157,786 at 32/21. Re-execution of the 98 archived signed envelopes
reproduced both receipts for each. The paired Liberty replay archive SHA-256 is
`4eabd9a15a24a3affe38a31c07a97cd75e5fde15a402eaccd8a429612452bf06`.
[Liberty source](https://github.com/syscoin/go-ethereum/tree/8b32566e0c4305dcaf07c1753e9f336db4a25d88)

The subsequent ROM subword table correction was checked separately on the same card.
The corrected 32/21 CLI at `b84a6316` proved the original four-payment fixture in
51.56 seconds from a cold process, with 22,186 MiB sampled peak VRAM. Its 118,642-byte
output had the same SHA-256 as the original fixture’s proof. Its matching Liberty
receipt consumed 5,154,938 gas and recorded the statement. The public 5757 recursion
control reverted with an empty statement registry. The CUDA table check
covered all 12,582,912 valid rows plus 24 signed/unsigned subword lookups in each
of BabyBear and Proth120, with zero mismatches. The paired timing table uses the
earlier commits. [ROM correction](https://github.com/syscoin/zksync-airbender/commit/b84a63161bcd9d4ad2850b9685aea5607e19ee0b)

### Finite outer soundness calculation

For the measured 31/20 verifier, a tighter finite interpolation certificate gives
**100.11362 conditional classical outer bits**. It uses the same four-way packing,
64 openings and PoW schedule as the measured GPU run. The fourth oracle has a
domain of 2³² elements. Changing the agreement threshold used in the analysis
from 19,571,104 to 17,711,840 lowers its query error and raises its initial list
bound from 346 to 424. Recounting the interpolation constraints and charging the
larger list to each affected term leaves 7.57% of the target error budget.
The verifier never reads this analytical threshold.

| Batching / external work | Original certificate (bits) | Revised certificate (bits) |
|---|---:|---:|
| 31 / 20 | 99.93383 | 100.11362 |
| 32 / 21 | 100.00094 | 100.18988 |

Run `python3 scripts/prover-rental/check_compact64_finite.py` to reproduce the
28 WHIR terms and the early GKR and handoff term as exact fractions. The script
uses the Proth120 sampler bound 37/2¹²⁸ and a Compact64 base joint list of 68. The
28-term mixed Johnson Soundcalc sum gives 85.91 bits for 31/20 under its own
bounds. Its individual terms and the finite certificate use different agreement
thresholds and must be aggregated separately. [DKT Lemma 4.3](https://opencryptology.org/2026/2056.pdf) · [WHIR Theorem 5.2](https://opencryptology.org/2024/1586/versions/20260428T172000Z.pdf) · [Pinned Soundcalc](https://github.com/ethereum/soundcalc/blob/2af5e7dfc01e4aef1bc0e544a3b75c1940b1dded/soundcalc/pcs/whir.py)

For the published 72-opening research schedule, the same finite ledger gives **98.01082 bits** at batching/external work 32/20.
Raising only its four OOD work settings from 11/9/6/3 to 16/14/11/8 gives **100.38947 bits** with revised interpolation supports.
Both numerical cases use a base joint list of 57. Their nominal outer nonce totals are 13,186,894,408 and 13,186,976,000 respectively, below the measured Compact64 schedule’s nominal 31,686,656,000. Both 72-opening layouts project to 123,834 raw bytes because the four nonces retain their widths. With the pinned mixed Johnson bounds and the same sampler, summing the 28 PCS terms gives 96.27928 and 96.61889 bits respectively. Both 72-opening cases remain unmeasured.

The finite calculation assumes that the constrained WHIR and GKR checks implement
the modeled relations and that work can be charged at each modeled transcript
prefix. Whole-proof security also requires Fiat–Shamir composition, hash binding,
inner recursion and binding to the settlement statement. Quantum soundness
requires a separate analysis.
