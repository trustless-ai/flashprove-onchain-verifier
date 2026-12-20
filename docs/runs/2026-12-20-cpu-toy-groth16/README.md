# FlashProve 2 stored-toy CPU Groth16 evidence

This is one real SP1 outer proof over the official stored FlashProve 2 toy input,
not a production model proof. The SP1 verifier accepts it; the V2 adapter returns
**false** because the authenticated toy statement has `verified=false`.
The adapter result is deliberate, not an on-chain success. No network deployment
was performed.

## Verify from a fresh checkout

Prerequisites: `sha256sum`, Foundry Forge **1.10.0**
(commit `083e22994195d6a7e3ad3104d0b57f478c9b9062`) and Solidity compilers
0.8.20 and 0.8.24 already installed in Foundry's compiler cache. Installing
Foundry or the compilers is a separate setup step; the offline commands below do
not install them. From this directory run:

```sh
sha256sum -c SHA256SUMS
for f in zk/v2/FlashProve2ZKVerifier.sol interfaces/IERC165.sol interfaces/IProofVerifier.sol interfaces/ISP1Verifier.sol; do
  cmp "src/$f" "../../../contracts/src/$f" || exit 1
done
RAYON_NUM_THREADS=2 forge test --offline -vv
```

The comparison checks that the four contract snapshots tested here match this
checkout's adapter and interfaces. Expected result: all checksums and comparisons
succeed; `test_validOuterStillRejectsToyStatement` passes. The test reads
`proof.bytes`, `public-values.bin` and `vkey.txt`, checks their lengths/key,
verifies the real SP1 Groth16 proof with the official v6.1.0 Solidity verifier,
and checks that the V2 adapter rejects the toy statement. The EVM is local and
ephemeral. This is an independently repeatable cryptographic verification, not a
proof-generation command and not a public-chain test.

The command was rerun on the recorded fixture with Forge 1.10.0 and the two
compilers above: **1 passed, 0 failed**, including backend acceptance and adapter
false. The SDK's independent light verifier also accepted `proof.bin` in the
original run (1.327 seconds). The 84 contract tests, including eight V2 mock
tests, were previously run against the adapter; they are separate from this one
real-fixture test and are not counted as rerun here.

## Inputs and entry points

- Native source and stored toy: [FlashProve 0.20.0 at
  `c0b901329435f3060a9b98720529ef1d5575ae69`](https://github.com/anthropics/FlashProve/tree/c0b901329435f3060a9b98720529ef1d5575ae69),
  `examples/stored`. The batch proof, request and receipt SHA-256 values are
  recorded in `summary.json`; `upstream-inputs.SHA256` records the other
  inputs and program files. In the pinned upstream checkout, run
  `sha256sum -c /path/to/evidence/upstream-inputs.SHA256` to check them.
  This directory does not duplicate the upstream proof or model inputs.
- Guest: [`zkvm-prover-v2/guest-v2/src/main.rs`](../../../zkvm-prover-v2/guest-v2/src/main.rs).
  The actual guest ELF SHA-256 was
  `c1c08fe49c36650041d79b616f2fc1219cb1efa9c9e08889d973a96305b6cba5`;
  its program vkey is in `vkey.txt`. The earlier pre-optimization ELF and
  vkey are not used. The ELF is not included; matching its hash is required
  before using a rebuilt ELF for SDK verification. The plan and program files
  are under upstream `proved/stored/a768f90d7e54447d76ca2cb218faa63f6e8ec1365c93c9f208c85f4b754ff096`.
- Host execution-only entry:
  [`zkvm-prover-v2/host-v2/src/main.rs`](../../../zkvm-prover-v2/host-v2/src/main.rs).
  The separately recorded CPU outer-proof driver is `sdk-runner/src/main.rs`,
  with its exact lockfile. Its `prove` mode was used once for this successful
  record. Do not invoke `prove` to replay the saved proof.
- Saved-proof SDK verification entry: `sdk-runner`'s `verify` mode. It
  requires SP1 SDK 6.10.0, the matching guest ELF, the pinned upstream checkout
  and dependencies; those prerequisites are not included here. The driver was
  built with `nightly-2026-02-27` (rustc `1.95.0-nightly`,
  `6a979b3e3`) using `cargo build --release --locked --offline` in
  `sdk-runner` with the required cached dependencies. With those
  prerequisites and an already built `fp2-toy-outer-run`, the executed
  invocation was equivalent to:

  ```sh
  fp2-toy-outer-run verify "$GUEST_ELF" "$UPSTREAM_DIR" "$EVIDENCE_DIR"
  ```

  `EVIDENCE_DIR` must contain the checked-in `proof.bin` and
  `public-values.bin`. This mode verifies and does not call a prover. The
  directly runnable Foundry test above does not need the ELF, upstream checkout
  or SDK installation.
- `proof.bin` is the 1,981-byte SDK-serialized proof;
  `proof.bytes` is the 356-byte SP1 on-chain proof encoding;
  `public-values.bin` is the exact nine-word, 288-byte ABI statement. Hashes
  are in `SHA256SUMS` and `summary.json`. The statement has G=0, K=0,
  E=0 and `verified=false`. See the [V2 report](../../flashprove-2-compatibility.md)
  for the metric's clipped-sum meaning and the K/E limits that the adapter
  does not enforce.

## CPU measurement and replay boundary

The run used project commit `4762cbf20fa55d04d007c3f9c4c9d2b1b921953c`,
SP1 SDK 6.10.0, SP1 Groth16 circuit v6.1.0, CPU mode and the fixed inputs
above. The CPU host driver and its Cargo.lock are supplied under `sdk-runner`;
the guest source and upstream stored sample are identified above. Guest ELF
and upstream data were already present, the host driver had just been built
with the locked offline dependencies, and v6.1.0 circuit artifacts were
already installed. OS page-cache state was not measured: do not describe the
result as a controlled cold-cache run. A non-proving two-container preflight
preceded it and is excluded from the timing.

For reference only, the actual driver invocation was equivalent to the
following, using a fresh output directory, a 64-thread resource allocation
and the fixed input paths. This is a **proving command**, not needed for
verification; do not run it to reproduce the acceptance check above.

```sh
RAYON_NUM_THREADS=64 TOKIO_WORKER_THREADS=64 GOMAXPROCS=64 \
  SP1_GROTH16_CIRCUIT_PATH="$CIRCUIT_DIR" SP1_CIRCUIT_MODE=release \
  CUDA_VISIBLE_DEVICES= NVIDIA_VISIBLE_DEVICES=void \
  fp2-toy-outer-run prove "$GUEST_ELF" "$UPSTREAM_DIR" "$NEW_OUTPUT_DIR"
```

The Docker wrapper retained the assigned CPU set, memory cap, disabled
network, and `GOMAXPROCS=64`; each SDK container invocation used a separate
temporary cidfile. The SDK's required internal verify was not bypassed. The
saved proof was written before extra post-proof assertions and independent
checks. The previous attempt's prove container completed but its internal
verify could not start because the wrapper reused a fixed cidfile; no final
SDK proof was saved. The sequential non-proving preflight and successful
rerun used distinct cidfiles. No further proof was generated to prepare this
evidence.

Recorded boundaries (UTC, 2026-12-20): process start 08:18:31; SDK proof
generation began 08:18:44; Groth16 Docker prove began 09:20:03 and its internal
verify began 09:20:27; proof returned and was saved at approximately 09:20:28;
independent SDK verification began 09:20:35 and succeeded. Driver-reported
3,715.362 seconds includes setup and proof generation, but excludes the later
independent verification and local EVM test. These are individual observations,
not controlled benchmark repetitions.

The CPU was an Intel Xeon 6982P-C, 32 physical cores / 64 logical CPUs, with
all 64 logical CPUs granted, the effective CPU set spanning them and no CPU
quota at the run's parent group. Worker settings were `RAYON_NUM_THREADS=64`,
`TOKIO_WORKER_THREADS=64` and container `GOMAXPROCS=64`; SP1 6.10.0 worker
defaults otherwise applied. CPU usage was measured in the isolated run cgroup
as change in `cpu.stat usage_usec` divided by elapsed monotonic wall time,
sampled every 10 seconds; it includes negligible keeper overhead, not unrelated
machine workloads. Over the 3,721.572-second sampling window, the mean was
59.820 equivalent logical CPUs and the largest 10-second sample was 63.706.
Thread samples observed activity on all 64 logical CPUs; assignment to a
specific CPU is approximate when threads migrate. The short Docker interval
included 10-second samples of 1.24 and 15.67 equivalent CPUs, so it did not
remain fully parallel; samples can straddle stages. Peak cgroup memory was
138,328,883,200 bytes (128.83 GiB). GPU was not used.

## Template for a later GPU comparison

Do not run a GPU job as part of this evidence replay. A future separately
authorized run should use the same pinned upstream input hashes, matching guest
ELF/vkey, SDK and Groth16 mode; report any change instead of assuming
comparability. Report independently:

| Field | CPU observation | GPU run |
|---|---|---|
| Input / ELF / vkey | fixed hashes above | record exact values |
| SDK / circuit / proof mode | 6.10.0 / v6.1.0 / CPU Groth16 | record versions and actual mode |
| Caches and preflight | artifacts warm; OS cache unknown; preflight excluded | record cold/warm/unknown and preflight |
| Start, proof completion, separate verify | UTC boundaries above | record each boundary and elapsed time |
| CPU usage | cgroup CPU-time delta / wall time, 10 s samples | same method, allocation, mean and peak |
| CPU and memory | 32 cores / 64 threads; peak 128.83 GiB | record topology and peak |
| GPU model / count / peak VRAM / utilization | not used | record each; include sampling method and interval |
| Proof and public values | 356 B / 288 B; SP1 accepts, toy adapter false | record sizes, hashes, acceptance and statement |

Different proof backends or runs need not produce identical proof bytes. Compare
verification outcomes and decoded public values, and separately report proof
hashes, sizes, settings, cache state, hardware and phase timing.
