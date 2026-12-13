# End-to-end GPU Groth16 proof of FlashProve's full-size example

**Status: completed.** On 2026-12-12 the verifier guest proved FlashProve's own **full-size example**
(`anthropics/FlashProve@9e2bdd8`, `examples/full-size`) with SP1 6.10.0 and circuit v6.1.0, in CUDA Groth16
mode on one NVIDIA A100. That example is in Llama 4 Maverick's shape, with synthetic weights, and its
FlashProve proof is 18,779,540 bytes. The guest checked it and committed the 128-byte FPV1 block with
verdict `YES`. The resulting 356-byte Groth16 proof was then verified on a local Anvil chain through the
official `sp1-contracts` v6.1.0 verifier, `FlashProveZKVerifier` and `ExampleAgentVerifier`, with the same
controls as the earlier runs.

Every earlier run in this repository proved the small fixture in `rust-verifier/fixtures`. This is the
first run on the full-size fixture. All on-chain work was local; nothing was deployed to a testnet or
mainnet.

## 1. Result at a glance

| Item | Recorded value |
|---|---|
| Source | this repository at `97357a3` (main after #13), unmodified, plus the three `config/*.fullsize.json` files in this PR |
| Input | `anthropics/FlashProve@9e2bdd8` `examples/full-size` (the `upstream/FlashProve` submodule at that commit); 9 files checked against `config/input-manifest.fullsize.json` (`fp-pv manifest --check`: MATCH) |
| Proof system | SP1 6.10.0, circuit v6.1.0, Groth16 |
| Backend | CUDA (`--mode cuda --proof-mode groth16`), built and run as in the [GPU report](end-to-end-gpu-groth16.md) (same toolchain, CUDA 12.8 runtime container) |
| Guest | ELF `02499ab8ca91cd4ee8e0a432392b7cbfeb76534aefd96adfc6661a5236a802b3` (12,241,728 B) |
| Program vkey | `0x007d9930dab38ed109c27a722c9dae977dab8b82f2ed5fd384017a32cd57e802` (`gen-vkey --check-elf`: MATCH) |
| Verdict / call status | `YES` / `0` |
| Commitment ID | `0x7a285919b43961861d9839530c26725accf26aa6d74e3c2afa31b9dc6bcd18fe` |
| Input digest | `0x3f7e7fbf794dbc20dd0e114ea616d0128f06e3f30cc1091b531705364f28967c` |
| Output hash | `0x9f4302297b0870eec5a9fa2e6dfd8b59c1fbcd80b5ba50be38f06c9abfd08592` |
| `proof.bytes` / public values / bundle | 356 B / 128 B / 640 B |
| Internal `proof_seconds` | 50,773.7 s (14 h 6 min 14 s), 02:53 to 16:59 UTC; the Groth16 wrap was under a minute of that |
| Hardware | 1× NVIDIA A100-SXM4-80GB (driver 580.196.11) |
| GPU memory | peak 26,389 MiB of 81,920; average utilisation 82% (10 s samples, 5,054 of them) |
| Host memory peak | 66.7 GiB (Slurm `MaxRSS` of the batch step, 69,968,828 KiB) |
| Machine | Deucalion (EuroHPC), `normal-a100-80` partition, one job of 14 h 10 min 26 s |

The artifacts are in [`runs/2026-12-12-gpu-a100-fullsize/`](runs/2026-12-12-gpu-a100-fullsize/) with a
`SHA256SUMS` file. `summary.json` is the prover's own summary, with only the ELF path made relative.
`proof.bin` is SP1's full proof object (1,823 B) as `fp-prover` saved it, for verifying off-chain with
`sp1-sdk`; `proof.bytes` is the 356-byte Groth16 proof the contract reads.
`fp-host.result.txt` is the off-guest verifier's result line for the same inputs.

**This is a different guest identity from the earlier reports.** The ELF above was built from `97357a3` on
the cluster; it is neither the checked-in `config/vkey.json` guest (`821a5322…`) nor the step9 CPU guest
(`997a0f10…`). Following the [CPU report](end-to-end-cpu-groth16.md)'s rule, a rebuild with a different
hash is a new program identity, so this proof verifies under the vkey above and no other. The vkey record
for it is `config/vkey.fullsize.json`.

## 2. Checks

- **Before proving.** `gen-vkey --check-elf` matched the ELF to `config/vkey.fullsize.json`, and
  `fp-pv manifest --check` matched all 9 input files to `config/input-manifest.fullsize.json`.
- **Inside the prover.** `fp-prover` verified the Groth16 proof locally after writing it.
- **Against the off-guest verifier.** `fp-host` (the same `fp-core` outside the zkVM) run on the same inputs
  gives `YES` for the same commitment ID, at 128 bits (`least-round=128.00`). `fp-pv check` matched the
  guest's 128-byte public values to that output: `MATCH (verdict YES, id 0x7a285919…18fe)`.
- **Off the proving machine.** On a separate machine, Succinct's `SP1VerifierGroth16` v6.1.0, built from
  `sp1-contracts` as published, accepts the proof and rejects one flipped bit in the public values, in the
  proof, or in the vkey (`ProofInvalid()`). Called directly, without the ERC-8274 wrappers, the
  verification transaction costs 248,017 gas.

## 3. Local on-chain verification and gas

`docs/scripts/verify-onchain-local.sh`, unchanged, with `CONFIG=config/flashprove.fullsize.json` on a fresh
Anvil chain (Foundry 1.5.1), `sp1-contracts` at `2ac5ecb`. The official verifier deployed with
`VERSION v6.1.0`, `VERIFIER_HASH 0x4388a21c…` and `VK_ROOT 0x002f850e…`, as the script requires.

| Case | `valid` | `usedTasks` | Tx gas |
|---|---|---|---:|
| one byte changed in the proof | false | false | 2,827,965 |
| one byte changed in the public values | false | false | 285,752 |
| **the proof as produced** | **true** | **true** | **312,779** |
| the same task again | false | true | 44,930 |

The two tampered bundles fail inside the inner `verify`, which `ExampleAgentVerifier` catches, so their transactions succeed with `valid=false`. Calldata is 836 B (9,572 gas). The verification gas is the same as the step9 CPU run of the small
fixture (312,779): the on-chain cost of a Groth16 proof does not depend on the size of the inference it
covers, and this bundle has the same 128-byte public values and 640-byte bundle. The receipts, the
tamper records and the deployed stack are in [`runs/2026-12-12-gpu-a100-fullsize/onchain/`](runs/2026-12-12-gpu-a100-fullsize/onchain/).
The explicit gas limit from the [GPU report](end-to-end-gpu-groth16.md#3-local-on-chain-verification-and-gas)
applies here too.

## 4. Reproducing it

### Verify the committed proof (no GPU)

`docs/scripts/verify-onchain-local.sh` runs on the committed bundle as it is. From the repository root, with
Foundry, `jq` and an `sp1-contracts` v6.1.0 checkout:

```sh
RUN=$PWD/docs/runs/2026-12-12-gpu-a100-fullsize
ROOT=$PWD OUT=$(mktemp -d) SP1_CONTRACTS=/path/to/sp1-contracts \
  CONFIG=$PWD/config/flashprove.fullsize.json \
  BUNDLE=$RUN/bundle.bin SUMMARY=$RUN/summary.json \
  DEPLOYER_PRIVATE_KEY=<a disposable local Anvil key> \
  bash docs/scripts/verify-onchain-local.sh
```

Use absolute paths and a fresh `OUT`: the script writes `$OUT/onchain` and does not protect an existing one.
The four cases in §3 should come out the same, gas included (checked on 2026-12-13 on a fresh chain). On
macOS the script needs GNU `stat` (`brew install coreutils`, then put its `gnubin` first on `PATH`).

### Prove it again (GPU)

Use the [GPU report](end-to-end-gpu-groth16.md#4-reproducing-on-a-slurm-cluster) setup with two changes:

```sh
git submodule update --init upstream/FlashProve     # 9e2bdd8: examples/full-size is part of it
WORK=/path/to/run REPO=$WORK/repo CONFIG=config/flashprove.fullsize.json \
  sbatch --time=24:00:00 docs/scripts/hpc/gpu-prove.sbatch
```

The full-size run takes about 14 h on one A100, well past the script's 6 h default. Check the ELF against
`config/vkey.fullsize.json` before proving (`gen-vkey --check-elf`). If your build produces a different
hash, record its vkey: the proof will be valid for that program, not for the one above.

**Exit status.** As in the GPU report, the CUDA client panics at shutdown
(`there is no reactor running, must be called from the context of a Tokio 1.x runtime`, in `sp1-cuda`
6.10.0) after the proof is written and verified, and the container step returned 134. The proof, the
local verification and the write were all logged before it.

## 5. What this run does not show

- Anything about production model weights: the full-size example has Maverick's shape and synthetic
  weights.
- That a rebuild produces these ELF bytes (see §1).
- Verification on a public chain. All on-chain figures are from local Anvil.
- Proving time on other GPUs, or with more than one GPU.

Run and on-chain checks by Tiago Merlini (@TMerlini) and Echo (@Echo-Merlini), Trustless-AI working group.
FlashProve, its verifier and the full-size example are the work of its authors (`anthropics/FlashProve`).

Compute for this work was provided on Deucalion (CNCA/FCCN) under project 2026.00071.INOVIA.VERTICECRIATIVO, awarded by FCT through the BSC AI Factory.
