# Sealed direct-v33 proving jobs

The direct worker consumes a sealed server schema-1 job. Obtain the
platform CLI from the approved Syscoin Airbender release. The prover service
and the wrapped GPU benchmark use different artifacts.

## 5757 development qualification

Era’s `tools/zksync-os-genesis-gen/qualification/5757-v33.2.json`
has SHA-256 `45a488dccb93b5964fa423cdfa5dc5b02ee3b472954ffb73e569cc682b59d938`.
It covers zkSYS 5757 settling on NEVM 57. Use these references to
reproduce the development pairing. Approval of a deployment, a platform
binary and a job remains separate.

| Input | Paired source |
| --- | --- |
| Qualification | [Era e6ab2f3b](https://github.com/syscoin/era-contracts/blob/e6ab2f3bcddb122ee4a4da96c9bdba5650241bfb/tools/zksync-os-genesis-gen/qualification/5757-v33.2.json) |
| Host and guest manifest | [zkOS 8b4507a7](https://github.com/syscoin/zksync-os/blob/8b4507a7802c3c0e6e6a5153bcc4cdb61dc5260a/zksync_os/reproduce/zksys-5757.toml) |
| Guest BIN and TEXT | [zkOS 1e725bff](https://github.com/syscoin/zksync-os/commit/1e725bffd274682bc04ea9de2c09510586dde291) |
| Recursive verifier programs and CLI | [Airbender e39610a6](https://github.com/syscoin/zksync-airbender/blob/e39610a689442d72f86576f8684bf3753fe11019/tools/cli/README.md) |
| Native verifier dependency | [Core b6bd3f13](https://github.com/syscoin/syscoin/blob/b6bd3f13f712ef05df9c9bd1220d45d9145c436c/src/native/Cargo.toml) |

The verifier permits at most 4,095 component proofs, including the final
pair. The ten-program limit includes the application. The earlier build
with a 1,024-component limit uses the same `native-ext6-nc1` name and NC4
header. Check the release digest to distinguish them. The Python worker
checks sidecar framing and byte limits.

## Approve a release

1. Pin the complete Era `5757-v33.2.json`. Build the guest at `os`. In the
   paired host checkout, check that `zksync_os/reproduce/zksys-5757.toml`
   names that commit as `guest_source` and the profile's `airbender` as
   `worker.revision`. Use this Airbender revision for the CLI, recursive
   programs and Core verifier. Reproduce the guest BIN, TEXT and trusted
   JSON digests. A guest or verifier change can alter the recursion hash.
2. Match the recursion hash, adapter runtime hash and verification key to
   the installation. After a change, reseal jobs for the selected deployment.
   Give the publisher and workers the same SHA-256 of the final qualification
   file, including whitespace. Never use a partial overlay or a Git tree ID
   as an approved pin.
3. Obtain each executable's approved SHA-256 independently of the profile,
   job and downloaded binary. A development build checksum records the
   executable tested. It grants no release approval. For a portable CLI
   use `embedded_fsv` on CPU or `gpu,embedded_fsv` on CUDA to include the
   verifier programs in the executable. Confirm that it supports
   `check-native-profile`, `prove`, `prove-batch --stream` for pickup and
   `export-native-proof` with NC4 output. Repeat the two-batch proof run
   with the selected binaries and check rejection of a mismatched profile.
   Replaying a saved artifact only exercises verification and export.

## Run one job

Set `APPROVED_RELEASE_SHA256`, `APPROVED_JOB_SHA256` and `APPROVED_CLI_SHA256`
from the approved qualification, assignment and platform release records.
Use 64 lowercase hex digits without `0x` for each. Select `BACKEND=cpu` or
`BACKEND=gpu` and install the matching executable. Create the private
parent directory `/rehearsal` and use a new output path outside the running
pickers' shared directory.

```sh
set -eu
export RUST_MIN_STACK=134217728
python3 scripts/prover-rental/direct_v33_worker.py \
  --job /sealed/batch --manifest-sha256 "$APPROVED_JOB_SHA256" \
  --qualification /release/5757-v33.2.json --qualification-sha256 "$APPROVED_RELEASE_SHA256" \
  --guest-bin /release/app.bin --guest-text /release/app.text \
  --trusted-params /release/trusted.json --backend "$BACKEND" \
  --cli /release/bin/cli --cli-sha256 "$APPROVED_CLI_SHA256" \
  --output /rehearsal/batch-result
```

Use an authenticated assignment for the manifest digest. Its manifest binds
the deployment addresses, runtime and verification key hashes, statement and
witness digest. Check the addresses against the installation independently.
The worker makes no chain query. It matches the release domain against the
`syscoin-direct-native-genesis-v1` qualification and requires the
`native-ext6-nc1` proof profile, integer `unrolled_prefix` of 1 and
`ethproofs-soundcalc` soundness mode.

The worker stages one verified executable at startup and reuses it for every
job until restart. Use an executable private temporary volume (`TMPDIR`) and
provide runtime libraries in the worker image. Restart the worker on upgrade.

Use a private POSIX directory supporting atomic rename and directory fsync.
The worker snapshots and authenticates the inputs. For each job it passes
the same trusted file and expected recursion to preflight and export.
Preflight checks support for the requested backend and the native recursion
identity. It cannot establish device availability or NC4 export support.

For a CPU replay, select the approved CPU executable and its digest,
set `BACKEND=cpu` and add `--artifact /path/to/proof.zlib` and
`--artifact-sha256 "$SAVED_DIGEST"` to the single-job command.
Both paths verify the unified proof, statement and recursion with the pinned
guest and trusted parameters before publishing one result directory.

Only `proof.nc4` goes to Core. The CLI writes the NC4 header `4e 43 0c 04`,
the decoded byte length as a little-endian uint32 and the sparsely packed
verifier words. The wire is 9 bytes to 2 MiB and may end between word
boundaries. The decoded stream must contain whole words and fit in 2 MiB.
The local `receipt.json` records the batch number, public input, recursion
hash, SHA-256 of the exact NC4 file and both assignment digests. It establishes
neither settlement nor payment. The operator must bind the result to the
active assignment before submission.

After interruption before publication, retry with the same approved inputs.
An abrupt process death can leave a private staging directory containing the
witness. Remove it after confirming its worker and child processes have exited.
Existing output is preserved and reported as an error, including on a retry
after successful publication. Reconcile it against the original job before
submission. This command performs no rental or broadcast.

## Concurrent pickup

Use the server's active spool and an existing private result directory
shared by the publisher and workers. Run one process per GPU using
`CUDA_VISIBLE_DEVICES` and the approved GPU CLI digest.

```sh
set -eu
export RUST_MIN_STACK=134217728
python3 scripts/prover-rental/direct_v33_worker.py \
  --pick /jobs --output /results --backend gpu \
  --qualification /release/5757-v33.2.json --qualification-sha256 "$APPROVED_RELEASE_SHA256" \
  --guest-bin /release/app.bin --guest-text /release/app.text \
  --trusted-params /release/trusted.json \
  --cli /release/bin/cli --cli-sha256 "$APPROVED_CLI_SHA256"
```

Only the trusted server may write the job directory. Its active markers
authorize manifest digests. Keep the independent qualification pin. Both
filesystems must support shared advisory `flock` locks across all participants.

The picker requires a CLI with `prove-batch --stream`. It starts a prover on
the first eligible claim and rescans immediately after processing work. Jobs
that arrive while proving can reuse the same GPU setup. The picker holds only
the current slot, checks the pinned inputs on every claim and verifies each
result before publishing it. Five idle seconds or 256 claims retire the
prover. The picker keeps polling. If the prover fails, restart the worker to
retry unpublished jobs. Completed results are preserved.

Workers poll once a second when idle. They take available batches in numeric
order, skipping busy slots and existing results. Keep the 256 reusable slot
files in place. For an orderly restart, send SIGTERM to the picker and wait
for exit. It stops and reaps the prover before releasing an in-flight claim.
After a forced kill, check for surviving children before restarting.

Before proving and again before publishing, the worker checks that the server
still holds its generation lock and the job is active. After a restart only
the new generation supplies work. The publisher looks for
`/results/<qualification-sha256>-<manifest-sha256>/`. A different
qualification digest makes it wait for a different directory, even if the
manifest matches. Reconcile both digests against the active assignment.

Workers may finish out of order. The server consumes finalized receipts in
order. This picker coordinates trusted local workers and holds no wallet
credentials. Sentry assignment and payout happen separately. The Runpod
FRI/SNARK supervisor uses a different job format. Stopping the local prover
does not cancel a rental.
