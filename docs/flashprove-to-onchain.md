# From FlashProve to on-chain verification

This example takes a FlashProve inference proof, verifies it inside SP1, and produces a Groth16
proof that an Ethereum contract can verify. The recorded run used a CPU and a local Anvil chain.

The actual proof source commit was `5d1afd74a6537473b8ee252398cf15be2da7a110`. The public release
assets for older identities are not this run's ELF or proof. See §4 for the distinction between
replaying the recorded proof and attempting a source rebuild.

```text
  FlashProve proof + inputs
              |
              v
  +------------------------------+
  | Rust FlashProve verifier     |
  | runs inside the SP1 zkVM     |
  +------------------------------+
              |
              v
  +------------------------------+
  | SP1 proves and compresses    |
  | the verifier's execution     |
  +------------------------------+
              |
              v
    Groth16 proof + public values
              |
              v
  +------------------------------+
  | On-chain verification        |
  |                              |
  | SP1 verifier checks the proof |
  | FlashProve contracts check   |
  | the result and task policy   |
  +------------------------------+
              |
              v
       Accepted or rejected
```

## 1. FlashProve proof

The starting point is the accepted FlashProve example: an inference proof and its associated
inputs. The proof is an input to our Rust verifier.

| File | Where | SHA-256 |
|---|---|---|
| FlashProve `example.proof` | [Proof file](../rust-verifier/fixtures/example.proof) | `5ed47fd101093e826a5bc833e57633e5a9237b49213c8f37cf518a3c1c8d9d99` |
| Input manifest | [Inputs and their hashes](../config/input-manifest.json) | `02c865f1589ec40e359142cb10adc0e614e7b397ec1320d5cc70bacb2f64b1fd` |

## 2. Verify in SP1 and produce a Groth16 proof

**Input:** the FlashProve proof and inputs from stage 1. This project's
[Rust FlashProve verifier](../rust-verifier/) checks the original proof. Its `no_std` core is
compiled into the [SP1 guest](../zkvm-prover/guest/), producing a guest ELF that runs in the zkVM.
SP1 proves and compresses that execution, then produces a Groth16 proof.

**Output:** the proof and the guest's public values, including the verdict and input/output
digests. The guest ELF identifies the program being proved; its matching SP1 program vkey is
`0x00b7a890fd9e87e628a3e61afcf69513c75e084c8b685693477678d7bec59e50`.

| File | Size | SHA-256 |
|---|---:|---|
| Guest ELF | 12,241,992 B | `997a0f1090e00dc68cf22d0e908bffeb17c740ef8230255a1de5e9726987cac0` |
| `proof.bin` — complete SP1 proof | 1,822 B | `9938aec96bf0e671f829c186754a465a990e0486e8700ee1c0a7c64e404e25ee` |
| `proof.bytes` — Groth16 proof | 356 B | `9b9f75248d1da45c3c8fc50f8ec48c00fd1467bba5b1c66147f9c27c98c874dc` |
| `public_values.bin` — guest output | 128 B | `83996c635c7acb17a9b91ff96d4b67ac93b3346dddf50fc91a8a3c8eb4686e4a` |

The guest commits exactly the 128-byte FPV1 block. `proof.bin` is the bincode proof;
`proof.bytes` is the 356-byte on-chain Groth16 encoding. Neither is downloaded from an older
release: build the guest from source and verify the ELF SHA-256 before generating the vkey.

## 3. Verify on-chain

**Input:** `bundle.bin` contains the Groth16 proof and public values. The call also supplies the
input/output digests; the verifier uses the matching program vkey. The
[FlashProveZKVerifier](../contracts/src/zk/FlashProveZKVerifier.sol) calls the
[official SP1 Groth16 verifier](https://github.com/succinctlabs/sp1-contracts/blob/2ac5ecbbe473421a963d67e55f182e9a36576f7c/contracts/src/v6.1.0/SP1VerifierGroth16.sol)
and checks the digests. The [example agent contract](../contracts/src/examples/ExampleAgentVerifier.sol)
checks task authorization, result policy, and task reuse.

**Output:** accepted or rejected. On the local Anvil chain, the valid bundle was accepted and the
task marked used; changed proof bytes, changed public values, and a repeat were rejected. The
guest result was `verdict=YES`, `call_status=0`. This was not a public-network deployment.

| File | Size | SHA-256 |
|---|---:|---|
| `bundle.bin` — encoded proof and public values | 640 B | `f12d63c4945b0bb1fabdc59fb0767554b9c035b8c1eaf577dca76773a2f50a6c` |
| `FlashProveZKVerifier.sol` source | — | see the checked-in source |
| `ExampleAgentVerifier.sol` source | — | see the checked-in source |

The official verifier identity has three distinct hashes, all recorded in the evidence record:
source `48e1db5b…`, complete artifact JSON `501cb171…`, and deployed runtime `33234020…`. The
official `VERIFIER_HASH()` is `0x4388a21c…e696`; it is not any of those three hashes.

Local addresses, transaction hashes and the result matrix are in the
[evidence record](evidence-record.md). The valid transaction used gas 312,779; the repeat used
44,930; the proof-tamper and public-values-tamper transactions used 2,827,965 and 285,752.

## 4. Availability

The public `v1.0.0`, `v1.0.1`, and `v1.1.0` release assets predate this proof. Their ELF and proof
files are not this run's new ELF (`997a0f10…cac0`) or this proof; do not present them as this
record. To replay the proof, obtain the matching step9 artifacts and use the recorded CPU vkey;
no proving run is necessary. A rebuild from source commit `5d1afd74…` is a separate path: verify
ELF size and SHA-256 before treating it as the recorded guest. See the
[end-to-end CPU Groth16 report](end-to-end-cpu-groth16.md) for both paths.
