# Sealed direct-v33 proving jobs

An operator can run one server schema-1 job using the GKR Airbender CLI with
`check-nevm-profile`, `prove` and `export-nevm-proof` support. Use a trusted CLI built
from the Airbender revision approved for this deployment. A GPU build is required
for the default backend. Use `--backend cpu` for a CPU run.

```sh
python3 scripts/prover-rental/direct_v33_worker.py \
  --job /jobs/sealed-batch --manifest-sha256 "$APPROVED_JOB_SHA256" \
  --qualification /release/qualification.json --qualification-sha256 "$APPROVED_RELEASE_SHA256" \
  --guest-bin /release/app.bin --guest-text /release/app.text \
  --trusted-params /release/trusted.json --cli /release/bin/cli \
  --output /results/batch-wrap.bin
```

Obtain the manifest digest through an authenticated assignment or directly from
the trusted operator. Approve the Era `syscoin-direct-gkr-genesis-v1` qualification
digest independently. The manifest authenticates deployment-specific addresses,
runtime hash, verification key hash, statement and witness digest. The qualification
binds the native genesis, edge and settlement chain IDs, protocol, guest BIN and
TEXT, trusted parameters and fixed recursion hash. The worker requires an integer
`unrolled_prefix` of zero and sets `RECURSION_UNROLLED_LAYERS=0` for proving.
Check the deployment pins against the intended installation. No chain query occurs here.
The full job manifest digest is the authorization boundary for the batch statement.

Place the output in a private operator-owned directory on a POSIX filesystem
supporting hard links and directory fsync. Inputs are streamed into a private
staging directory and verified before proving. The worker first checks the
compiled benchmark flags and backend with `check-nevm-profile`. Older CLIs
or mismatched builds stop here. This check runs without a proof or GPU and
does not test device availability. The worker removes the
`AB_PESSIMISTIC_L1_WHIR_SCHEDULE` override for proving and export. The exporter
checks the same profile again before opening the proof. It
checks the compression proof, release recursion identity and wrap registers. A
successful run publishes raw wrap calldata atomically. Final wrap verification
takes place on NEVM. Dispatch, Sentry identity, payment credit and transaction
submission are separate operations.

After interruption before publication, retry with the same approved inputs.
An abrupt process death can leave a private staging directory containing the
witness. Remove it after confirming its worker and child processes have exited.
Existing output is preserved and reported as an error, including on a retry
after successful publication. Reconcile it against the original job before
submission. This command performs no rental or broadcast.

## Concurrent pickup

Replace `--job` and `--manifest-sha256` with `--pick /jobs` and set
`--output /results` to an existing private directory shared by the workers.
Run one process per GPU using `CUDA_VISIBLE_DEVICES`. Only the trusted server
may write the job directory. Its active markers authorize manifest digests.
Keep the independent qualification pin. Both filesystems must support shared
advisory `flock` locks across all participants.

Workers poll once a second when idle. They take available batches in numeric
order, skipping busy slots and existing results. Keep the 256 reusable slot
files in place. Process exit releases a claim. The worker checks that the
server still holds its generation lock and the job is still active before
proving and again before publishing. After a restart only the new generation
supplies work. Reconcile `<qualification-sha256>-<manifest-sha256>.bin`
against the current assignment before submitting it.

This path exports one NEVM wrap per batch. Workers can finish out of order
while the server consumes finalized receipts in order. Native proof settlement
and cross-batch aggregation are outside this worker's scope.

## Offline rehearsal

For offline RC1 rehearsal, use `--rc1-benchmark` with the approved
`proof_profile` value `compact64-wrap22-32-21-benchmark`. Both selections are
required before proving. The CLI build must enable `AB_V33_WRAP22_BENCH`,
`AB_V33_COMPACT64_BENCH` and `AB_V33_POW32_21_BENCH`. Keep this experimental
calldata out of production submission. Before renting a GPU, check the RC1
binary directly with the same flags the worker will use.

```sh
cli check-nevm-profile --backend gpu --wrap22-benchmark --compact64-benchmark --pow32-21-benchmark
```
