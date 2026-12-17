# FlashProve verification record

Meta Earth EVM testnet, chain **400**, block **5,631,403**, block hash `0x0261a7ead341747ede8086fa7115fe45b9d675ede00b792437e83dee00a5dd35`. Record captured on December 2, 2026 UTC. The block timestamp and raw ABI words are in `me-testnet.json`.

| Claim | Change relative to original | ME eth_call |
| --- | --- | --- |
| Original | Upstream public values, key, digests and proof | true |
| Changed output | XOR 1 in the final byte of the caller's claimed output hash (0x43 to 0x42). Identical proof and public values | false |
| Changed proof | XOR 1 in the last proof byte, then ABI-encode again. Identical input, claimed output and public values | false |

## Replay the RPC calls

Unzip this kit and run `node replay.mjs` (Node 20+). In the full project, run `node evidence/replay.mjs`. The default repeats the exact block and checks its hash. `node replay.mjs --latest` makes a fresh observation if the RPC has pruned historical state. Supply a compatible endpoint through `ME_EVM_RPC` if needed. The original endpoint is the public HTTP endpoint in the [official ME SDK](https://github.com/openmetaearth/meta-earth-js-sdk). The script checks chain ID and calldata fingerprints. RPC errors, reverts and invalid ABI data count as failures to reproduce.

Each request has `method=eth_call`, no destination, the creation calldata in `requests.json`, and a 10,000,000 gas cap. The Probe constructor checks the exact official verifier initcode hash, creates the official SP1 verifier and the FlashProve wrapper in the transient execution context, calls `verify`, and returns a canonical ABI boolean. The returned word is the result of a Solidity call. This operation signs and broadcasts zero transactions. It produces no permanent address, transaction hash, token charge or receipt. An enduring verifier deployment, application-level task consumption and ME transaction gas remain future measurements.

## Verify the supplied materials

`fixture.json` contains the upstream Groth16 proof, 128 public-value bytes and full 640-byte bundle as hex. It also records the exact Solidity creation bytecode used in the calls. `compiler-input.json` and `sp1-compiler-input.json` contain the complete source graphs, versions are solc **0.8.24** and **0.8.20**, respectively. The verifier is circuit **v6.1.0**. The app never claims to regenerate the A100 proof. In the full judge source tree run `cd site && npm ci && cd .. && node evidence/rebuild.cjs` to recompile both programs and check all three calldata blobs byte for byte. `result-v1.txt` contains the 440 canonical output bytes without a trailing newline. Its SHA-256 equals the published output hash.

[FlashProve snapshot](https://github.com/trustless-ai/flashprove-onchain-verifier/tree/5d1afd74a6537473b8ee252398cf15be2da7a110) · [Public proof and checksums](https://github.com/trustless-ai/flashprove-onchain-verifier/tree/5d1afd74a6537473b8ee252398cf15be2da7a110/docs/runs/2026-11-29-gpu-a100) · [Official SP1 verifier](https://github.com/succinctlabs/sp1-contracts/tree/2ac5ecbbe473421a963d67e55f182e9a36576f7c/contracts/src/v6.1.0)

See `licenses/` for upstream notices. The simulated calls use the stateless ZK verifier. A caller that settles funds must also enforce model commitment, verdict, status and authorization in its application policy.

## Compute acknowledgement

Deucalion A100 run, job 2278956.

Compute for this work was provided on Deucalion (CNCA/FCCN) under project 2026.00071.INOVIA.VERTICECRIATIVO, awarded by FCT through the BSC AI Factory.
