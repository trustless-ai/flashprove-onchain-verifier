<div align="center">
    <img width="3265" height="994" alt="trustless-ai" src="https://github.com/user-attachments/assets/9ed2ab1a-aab5-4133-a5e2-5bcbdad0ffea" />
</div>

# flashprove-onchain-verifier

**Generate on-chain proofs for AI inference verification (based on [FlashProve]) using SP1 and
ERC-8274, with a 356-byte proof and a verification transaction costing 312,779 gas in the step9 CPU run.**

## Implementation

**Two stateless [ERC-8274] `IProofVerifier` implementations for [FlashProve] inference proofs — one
backed by a zk proof, one backed by a committee attestation. Deploy either once; every agent
verifier on the chain can call it.**

FlashProve checks a model's inference without re-running the model: a proof is verified against a
commitment, and the answer is recomputed from public data. This repository is the on-chain half of
that — the contracts that accept that evidence, and the toolchain that produces it.

```text
┌──────────────────────────────────────────────────────────┐
│  IAgentVerifier — stateful, written by the application   │
│   task · policy · authority · holds the IProofVerifier   │
│  verify(inputHash, outputHash, metadata, proof) → bool   │
└────────────┬───────────────────────────────┬─────────────┘
             │                               │
             ▼                               ▼
┌─────────────────────────┐    ┌───────────────────────────┐
│  FlashProveZKVerifier   │    │ FlashProveAttestVerifier  │
│      proofSystem()      │    │       proofSystem()       │
│       = "zk/sp1"        │    │ = "attestation/multisig"  │
│   SP1 proof over FPV1   │    │   committee signatures    │
└────────────▲────────────┘    └─────────────▲─────────────┘
             │ SP1 proof                     │ signatures
┌────────────┬────────────┐    ┌─────────────┬─────────────┐
│       zkvm-prover       │    │         committee         │
│     guest, compiled     │    │   pre-approved signers    │
└────────────▲────────────┘    └───────────────────────────┘
             │ compiled into the guest
┌────────────┬────────────┐
│      rust-verifier      │
│    fp-core (no_std)     │
└─────────────────────────┘
```

Once, from the top: your `IAgentVerifier` holds the address of one of the two on-chain verifiers
and asks it one question — is this input/output pair supported by this evidence? Below it the answer
comes from two different places: `zkvm-prover`, which compiles `rust-verifier`'s `no_std` core into
an SP1 guest, or a committee signing outside the chain. Only the two verifiers are deployed, each
once, and neither of them holds state; every application brings its own `IAgentVerifier` on top.

## The contracts

Both are stateless implementations of [ERC-8274]'s inner layer, `IProofVerifier`. Applications wrap
one in their own stateful `IAgentVerifier` — which holds the task, the policy and the authority —
and settlement contracts call that, never this.

| Path | Contract | `proofSystem()` | Evidence |
|---|---|---|---|
| `zk/` | `FlashProveZKVerifier` | `"zk/sp1"` | an SP1 proof over FPV1 public values |
| `attestation/` | `FlashProveAttestVerifier` | `"attestation/multisig"` | signatures from a pre-approved committee |

Both answer the same call:

```solidity
verify(bytes32 inputHash, bytes32 outputHash, bytes calldata metadata, bytes calldata proof)
    external view returns (bool);
```

The zk path answers true only when SP1 accepts the proof for `programVKey` and the public values'
two digests equal the caller's hashes. The attestation path answers true once enough distinct
committee members signed the same input/output pair — a guarantee that rests on the committee, not
on a proof system. Its EIP-712 preimage and `bytes[]` signature bundle are documented in
[contracts/README.md](contracts/README.md#the-attestation-path).

Neither reverts on bad evidence: both return `false`.

## Using it

`metadata` is 32 bytes on both paths — the SP1 program vkey on the zk path, a configuration hash on
the attestation path. `proof` is the public values plus the proof on the zk path, and the signature
bundle on the attestation path.

`inputHash` and `outputHash` are defined by the backend, and [ERC-8274] requires that definition to be
documented:

```
INPUT_DOMAIN     = "FlashProve/input-v1\0"
input_digest     = SHA-256(INPUT_DOMAIN ‖ length-prefixed ten inputs, in guest read order)
result_v1_digest = SHA-256(result-v1 line, newline excluded); zero when absent
```

Implemented in `zkvm-prover/fp-pv/src/inputs.rs`; `contracts/README.md` has the FPV1 block and both
hash schemes.

`contracts/src/examples/ExampleAgentVerifier.sol` is a complete outer layer to copy from: it binds a
verifier, a program vkey, a commitment ID and an accepted-verdict mask, authorizes agents, and
consumes the task on success. Everything else — which verdicts count, who may submit — is policy,
and policy is yours.

```sh
cd contracts && forge test          # 46 tests, including the negative controls
contracts/scripts/anvil-smoke.sh    # the whole call path on a local anvil
cd zkvm-prover && cargo test --workspace
rust-verifier/scripts/parity.sh     # CLI parity gates against the C++ reference
```

A flipped proof byte or a wrong commitment ID must come back `NO`, exit 1. The `no_std` gate:

```sh
grep -rn "use std\|extern crate std\|static mut" rust-verifier/fp-core/src/ \
  && echo VIOLATION || echo NO_STD_OK
```

The checked-in `config/vkey.json` identifies the historical GPU guest (`821a5322…`, vkey
`0x00c70855…`). The step9 CPU run below used guest `997a0f10…` and vkey `0x00b7a890…`.
Do not use the checked-in vkey for the step9 proof; see the [CPU report](docs/end-to-end-cpu-groth16.md)
for the exact vkey and temporary configuration.

## End-to-end verification

| Prover | Proof | Proof generation | Proof size | On-chain bundle size | Verification gas |
|---|---|---:|---:|---:|---:|
| CPU | SP1 Groth16 | 31 h 58 min 31.7 s | 356 B | 640 B | 312,779 gas |
| GPU | SP1 Groth16 | 1 h 6 min 9 s | 356 B | 640 B | 312,803 gas |
| GPU, full-size example | SP1 Groth16 | 14 h 6 min 14 s | 356 B | 640 B | 312,779 gas |

CPU run on: Intel Xeon 6982P-C, 64 vCPUs, 512 GiB RAM · Peak memory: 233.2 GiB (whole machine, sampled).
GPU run on: 1× NVIDIA A100-SXM4-80GB, 32 cores · Peak host memory: 11.7 GiB. The GPU report is a
historical GPU-specific run; both the step9 CPU run and the GPU run use 128-byte public values and a
640-byte bundle, so the on-chain gas is about 312.8k on both ([GPU report](docs/end-to-end-gpu-groth16.md)).
GPU full-size run on: 1× NVIDIA A100-SXM4-80GB · Peak host memory: 66.7 GiB · Peak GPU memory: 25.8 GiB. It proves
FlashProve's own `examples/full-size` (Maverick's shape, synthetic weights, an 18.8 MB FlashProve proof) instead of
the small fixture, under its own guest vkey `0x007d9930…`; the on-chain cost is the same
([full-size report](docs/end-to-end-gpu-fullsize-groth16.md)).

> **GPU compute credit**
>
> Compute for this work was provided on Deucalion (CNCA/FCCN) under project 2026.00071.INOVIA.VERTICECRIATIVO, awarded by FCT through the BSC AI Factory.

Verified through the [ERC-8274 verifier](contracts/src/zk/FlashProveZKVerifier.sol) on a local Anvil chain; gas is for the complete
verification transaction. [Proof path and artifacts](docs/flashprove-to-onchain.md).

## FlashProve 2 support (0.20.0)

The workflow and measurements above use FlashProve 0.16.0 (V1). V2 targets
[FlashProve 2 (0.20.0), pinned at `c0b90132`](https://github.com/anthropics/FlashProve/tree/c0b901329435f3060a9b98720529ef1d5575ae69)
and is separate: V1 proofs, keys and commitments are not compatible with V2.

| V2 path | Entry point |
|---|---|
| [`zkvm-prover-v2/fp2-core/`](zkvm-prover-v2/fp2-core/) | Pinned FlashProve 2 verifier core; the standalone reference is upstream [`fv verify`](https://github.com/anthropics/FlashProve/blob/c0b901329435f3060a9b98720529ef1d5575ae69/proved/README.md). |
| [`zkvm-prover-v2/host-v2/`](zkvm-prover-v2/host-v2/src/main.rs) | Local host for executing the guest against stored fixtures; does not generate proofs. |
| [`zkvm-prover-v2/guest-v2/`](zkvm-prover-v2/guest-v2/src/main.rs) | SP1 guest that checks the native FlashProve 2 proof and emits the V2 public statement. |
| [`contracts/src/zk/v2/`](contracts/src/zk/v2/FlashProve2ZKVerifier.sol#L57) | `FlashProve2ZKVerifier.verify(...)`, the ERC-8274 entry point for the outer SP1 proof. |

The contract keeps the same `verify(...)` interface, but uses a V2-specific proof profile and
requires the authenticated gap bound `G` to be below the deployment threshold. V2 has been
checked with the official toy proof and mocked contract tests. A real CPU SP1 Groth16
outer proof is accepted by the SP1 verifier, while the V2 adapter returns false for the
toy statement. See the [replay instructions and evidence](docs/runs/2026-12-20-cpu-toy-groth16/)
and [V2 report](docs/flashprove-2-compatibility.md); production and public-chain
end-to-end verification remain unvalidated.

## Contribution

This repository is one project under [trustless-ai](https://github.com/trustless-ai) — an open home
for the standards, reference implementations and live proofs that make AI claims checkable by
recomputation rather than by trust. How the organisation works, and what else lives in it, is in the
[org README](https://github.com/trustless-ai).

- **Open a PR.** A bug, a doc fix, a test, a better hash scheme — every contribution counts, and we
  review as fast as we can. One rule, the same as the org's: nothing goes in that a third party
  cannot independently verify from public data.
- **Talk it through on [Telegram](https://t.me/+P7blHRwexzAyYWZh).** Brainstorm, share ideas, meet
  the people building this. No commitment needed.

The most useful contribution right now is an independent run: deploy the verifier on a chain you
care about, call `verify()`, and send us the gas figure we are still missing.

## License

Apache License 2.0 — the same license as the FlashProve reference implementation and the SP1 zkVM.
See `LICENSE`, and `NOTICE` / `THIRD_PARTY.md` for the third-party notices.

[ERC-8274]: https://ethereum-magicians.org/t/erc-8274-ai-inference-proof-verification/28083
[FlashProve]: https://github.com/anthropics/FlashProve
