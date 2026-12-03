# End-to-end GPU Groth16 proof and local on-chain verification

**Status: completed.** On 2026-11-29 the accepted FlashProve example was proved with SP1 6.10.0 and
circuit v6.1.0 in **CUDA Groth16** mode on one NVIDIA A100. The guest is the FPV1-only guest from #8,
which commits only the 128-byte FPV1 block. The bundle was then verified on a local Anvil chain
through the official `sp1-contracts` v6.1.0 verifier, `FlashProveZKVerifier` and
`ExampleAgentVerifier`, with the same controls as the CPU run.

This report records the GPU run and how to reproduce it on a Slurm cluster without root or Docker.
It is a **historical GPU-specific record** using the 821a guest; the current canonical CPU result
is the [step9 CPU report](end-to-end-cpu-groth16.md) (ELF `997a0f10…cac0`, 128-byte public values,
640-byte bundle, 312,779 gas). The v1.0.0 comparisons below are retained as history. All on-chain
work was local; nothing was deployed to a testnet or mainnet.

## 1. Result at a glance

| Item | Recorded value |
|---|---|
| Proof system | SP1 6.10.0, circuit v6.1.0, Groth16 |
| Backend | CUDA (`--mode cuda --proof-mode groth16`), `fp-prover` built with `--features cuda,sp1-sdk/native-gnark` |
| Guest | `main` after #8: ELF `821a53222f2cdb2612833caf5e37c8ee8023c816fc72cbe726adb644244ae519` (12,241,696 B) |
| Program vkey | `0x00c70855284536e82261c4682fe682bac8ab38ec39bc57559e2495425dc821bb` (`gen-vkey --check-elf` and `--check`: MATCH) |
| Verdict / call status | `YES` / `0` |
| Commitment ID | `0x79a5a2bc7a469b40df73dedf40abeb740671e8ae8077738bd3743897aeb22183` |
| Input digest | `0xe0ea24c85e2fe7e6458b8d574aa429bb0e9e7ce0a25b6efc605e4afbd3294392` |
| Output hash | `0x0af488bb91e0d3b3b645a7f44f990968e50312a40ff4c88b0d606283e9b4ec43` |
| `proof.bytes` / public values / bundle | 356 B / **128 B** / **640 B** |
| Internal `proof_seconds` | 3,968.840 s (1 h 6 min 9 s), Groth16 wrap included (about 50 s) |
| Hardware | 1× NVIDIA A100-SXM4-80GB (driver 580.178.04), 32 cores; GPU memory about 26 GiB in use mid-run |
| Host memory peak | 11.7 GiB (Slurm `MaxRSS` 12,296,016 KiB) |
| Machine | Deucalion (EuroHPC), `normal-a100-80` partition, one job of 1 h 6 min 26 s |

The artifacts are in [`runs/2026-11-29-gpu-a100/`](runs/2026-11-29-gpu-a100/) with a `SHA256SUMS` file.
`summary.json` is the prover's own summary, with only the ELF path made relative.

## 2. Independent checks

- **Official verifier, off the proving machine.** `recompute-sp1-proof` (trustless-ai/recompute-kit#93)
  runs Succinct's SP1VerifierGroth16 v6.1.0 from sp1-contracts `2ac5ecb`, with the three sources
  hash-pinned, under forge. It gives **verified-good** with `--expect-verdict YES`, the commitment ID and
  the input digest. Four tampered copies (public values, vkey, a proof word, the nonce) are rejected.
  Under the v1.0.0 vkey the same proof is verified-bad, as it should be for a different program.
- **Same 128 bytes as before.** `public_values.bin` is byte-identical to the first 128 bytes of the
  v1.0.0 release `public_values.bin`. It is also identical to a full `host-exec` run of the same ELF on
  a different machine (27,030,526,616 cycles, `PASS … matches fp-host`). The contract reads exactly the
  same values as with the v1.0.0 guest.
- **The circuit bundle.** The `SP1VerifierGroth16.sol` and `Groth16Verifier.sol` shipped in the v6.1.0
  Groth16 circuit archive are byte-identical to the sp1-contracts `2ac5ecb` sources (SHA-256
  `48e1db5b…76d0` and `d5e77712…c457`).

## 3. Local on-chain verification and gas

`docs/scripts/verify-onchain-local.sh` with the fixes from #9, with both bundles on fresh Anvil chains:

| Bundle | tamper proof | tamper pv | valid | replay | Verify tx gas | Calldata |
|---|---|---|---|---|---:|---:|
| v1.0.0 (6,711 B public values) | false | false | **true** | false | 486,204 | 7,428 B (114,828 gas) |
| This run (128 B public values) | false | false | **true** | false | **312,803** | 836 B (9,596 gas) |

The new bundle costs **173,401 gas less (−35.7%)**. About 105k of that is calldata; the rest is
hashing and copying 6.6 KB less in the verifier. The v1.0.0 figure is within 12 gas of the 486,216
recorded in the CPU report.

The verify call must carry an explicit gas limit. `ExampleAgentVerifier` catches a failing inner
`verify` and returns `valid=false`, so `eth_estimateGas` returns the lowest gas at which the
transaction does not revert. At that gas the pairing check runs out and a valid proof reads as
invalid; with estimation, the v1.0.0 bundle itself came back `valid=false`. This applies to any
consumer of the ERC-8274 path, not only to the script.

## 4. Reproducing on a Slurm cluster

The scripts are in [`scripts/hpc/`](scripts/hpc/): `env.sh` for the build and `gpu-prove.sbatch` for the
proof. What the run needed beyond `--features cuda`:

1. **A newer glibc for the GPU server.** `sp1-cuda` downloads `sp1-gpu-server` v6.10.0 from Succinct's
   release into `~/.sp1/bin`. It needs glibc ≥ 2.34 and `libcudart.so.12`. On an older host OS
   (Rocky 8.5 here, glibc 2.28) run the prover inside `nvidia/cuda:12.8.0-runtime-ubuntu24.04` under
   Singularity. `fp-prover` built on the host runs unchanged inside it.
2. **Driver libraries in the container.** Where `singularity --nv` binds nothing, bind the host's
   `libcuda` and `libnvidia-*` by hand (never the host glibc), as `gpu-prove.sbatch` does.
3. **Offline Groth16 circuit.** GPU nodes may have no route to S3. Pre-install
   `v6.1.0-groth16.tar.gz` (6.2 GB, 7.9 GB extracted) into `~/.sp1/circuits/groth16/v6.1.0` from a node
   that has internet, and create the `.complete` marker that SP1's own installer would write.
4. **Toolchain.** `native-gnark` builds gnark through cgo (Go) and runs bindgen (libclang plus its
   resource headers). `env.sh` lists where each tool came from and how it was checked.
5. **Exit status.** `fp-prover` exits with 134 after printing `wrote …`, when the CUDA client aborts
   during shutdown; the outputs are complete and verified. `gpu-prove.sbatch` keeps every other
   non-zero exit, and accepts 134 only when this job's own run wrote all four artifacts and the
   prover logged both `verified locally` and the write. A genuine failure still fails the Slurm job.

## 5. What this run does not show

- That a rebuild produces these ELF bytes. A rebuild of the unmodified v1.0.0 source in the official
  `sp1:v6.10.0` image differed from the release ELF by 16 bytes, so treat the ELF hash above as the
  identity, as the CPU report does.
- Anything about production model weights: this is the same synthetic example as the CPU run.
- Proving time on other GPUs, or with more than one GPU (`fp-prover` used one device).

Compute for this work was provided on Deucalion (CNCA/FCCN) under project 2026.00071.INOVIA.VERTICECRIATIVO, awarded by FCT through the BSC AI Factory.
