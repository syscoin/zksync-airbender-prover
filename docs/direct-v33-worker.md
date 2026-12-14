# Sealed direct-v33 proving jobs

An operator can run one server schema-1 job using the GKR Airbender CLI with
`check-native-profile`, `prove` and `export-native-proof` support. Obtain the
platform-specific CLI and its SHA-256 from the approved Syscoin Airbender
release. The prover service binaries are separate artifacts. Use a GPU build
for the default backend or specify `--backend cpu` for CPU verification and proving.

```sh
python3 scripts/prover-rental/direct_v33_worker.py \
  --job /jobs/sealed-batch --manifest-sha256 "$APPROVED_JOB_SHA256" \
  --qualification /release/qualification.json --qualification-sha256 "$APPROVED_RELEASE_SHA256" \
  --guest-bin /release/app.bin --guest-text /release/app.text \
  --trusted-params /release/trusted.json \
  --cli /release/bin/cli --cli-sha256 "$APPROVED_CLI_SHA256" \
  --output /results/batch-result
```

Obtain the manifest digest through an authenticated assignment or directly from
the trusted operator. Approve the Era `syscoin-direct-native-genesis-v1` qualification
digest independently. The manifest authenticates deployment-specific addresses,
runtime hash, verification key hash, statement and witness digest. The qualification
binds the native genesis, edge and settlement chain IDs, protocol, guest BIN and
TEXT, trusted parameters, adapter runtime, verification key and recursion identity.
The worker requires the `native-ext6-nc1` proof profile, integer `unrolled_prefix`
of 1 and `ethproofs-soundcalc` soundness mode. Check the deployment addresses
against the intended installation. No chain query occurs here.

Pin the CLI digest independently of both the job and the downloaded binary.
The worker stages one verified executable at startup and reuses it for every
job until restart. Use an executable private temporary volume (`TMPDIR`) and
provide runtime libraries in the worker image. Restart the worker on upgrade.

Use a private POSIX directory supporting atomic rename and directory fsync.
The worker snapshots and authenticates the inputs, then checks the CLI backend
and release recursion identity before GPU work. This does not test device
availability. For recovery, supply `--job`, `--artifact /path/to/proof.zlib`,
`--artifact-sha256 "$SAVED_DIGEST"` and `--backend cpu` to skip proving.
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

Replace `--job` and `--manifest-sha256` with `--pick /jobs` and set
`--output /results` to an existing private directory shared by the workers.
Run one process per GPU using `CUDA_VISIBLE_DEVICES`. Only the trusted server
may write the job directory. Its active markers authorize manifest digests.
Keep the independent qualification pin. Both filesystems must support shared
advisory `flock` locks across all participants.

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
still holds its generation lock and the job is active. After a restart only the new generation
supplies work. Reconcile `<qualification-sha256>-<manifest-sha256>`
against the current assignment before submitting it.

Workers may finish out of order. The server consumes finalized receipts in
order. This picker coordinates trusted local workers and holds no wallet
credentials. Sentry assignment and payout happen separately. The Runpod
FRI/SNARK supervisor uses a different job format. Stopping the local prover
does not cancel a rental.
