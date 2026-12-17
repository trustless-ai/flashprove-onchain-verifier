# ME Hub execution records for the small fixture

See [the full-size deployment](../README.md#full-size-synthetic-inference-on-me-hub) for the later application and transaction records.

## Mainnet · EVM chain 2404

- HarborVerifier application `0xC26F353344dfF1f74888C8b7A3708554A67D9383`
- FlashProveZKVerifier adapter `0xd76b0a3b12d4cf015DA329D77DD1d0104b016150`
- SP1 Groth16 verifier `0x8B5D287688Eb3De99958F5853bab543f0f57958b`

| Operation | Block | Receipt gasUsed | Transaction hash |
| --- | ---: | ---: | --- |
| Contract creation | 16598121 | 3086415 | `0xe882dac0f68ffac86eaa9dfa55716dcc3848a08e39dd4ba5838e0303fb6d05bd` |
| Original, valid and consumed | 16598123 | 375000 | `0x9c0dbdcf610101395518f4bc6a6dcba1ed7d1dcf609c90cf0ebe18cffb49485d` |
| Changed output, rejected and unused | 16598125 | 375000 | `0x41b9ff5d63591085cea17f59662f52fe02db0e4c4e205c5cf9c13a9dd0bb84a2` |

Read [mainnet-receipts.json](mainnet-receipts.json) for the original receipts, task IDs, event digests and runtime code hashes. Gas figures come directly from the receipt. They may reflect network charging rules.

The deployment account spent 0.02129932 MEC across these three zero-value transactions, measured by the balance change from block 16,598,120 to block 16,598,125.

## Testnet · EVM chain 400

- HarborVerifier application `0x800BdBfC363dcFBaBc1F371609D7F5E1a443cBDE`
- FlashProveZKVerifier adapter `0x553f17e650F48a91Cf3B0FaC8550e3DFac26B78A`
- SP1 Groth16 verifier `0x8bf3a9dFd184fCf934d602fA29db03668678e756`

| Operation | Block | Receipt gasUsed | Transaction hash |
| --- | ---: | ---: | --- |
| Contract creation | 5892922 | 4000000 | `0x8f67ca22a5f2d32060d4d9b3d3d91966478968a75b0ce6f698331ec2513bac43` |
| Original, valid and consumed | 5892923 | 600000 | `0xcda24096c48e732da067e6fbfe46859f9b658d4c2d3ab572e7df401dc3e7ae60` |
| Changed output, rejected and unused | 5892924 | 600000 | `0xa88ebb71c56def50179a1a5aa3626c5d8deb4e6d9ade91a94a536fb4ec5c3f18` |

Read [me-receipts.json](me-receipts.json) for the original receipts, task IDs, event digests and runtime code hashes. Gas figures come directly from the receipt. They may reflect network charging rules.

## Reading the results

Both verification transactions completed successfully. The application emitted `VerificationCompleted.valid` and marked only the valid task as used. The calls use distinct fresh task IDs so that replay protection cannot explain the rejection. Both calls carry the same 640-byte bundle, model commitment, agent ID, SP1 key and input. The second output digest ends in 0x42 instead of 0x43. The digest covers a 440-byte result-v1 record. The fixture is a small synthetic example. The allowlist checks an agent identifier and does not authenticate the sender. There is no payment or escrow.

## Independent verification

Run from `examples/me-hub` in the repository with Node 22.12+ and npm. No wallet is needed.

```sh
npm ci --prefix site --ignore-scripts
node evidence/rebuild.cjs
node me-deployment/verify.cjs --audit
node me-deployment/verify.cjs --main-audit
node me-deployment/check-mainnet.cjs
node me-deployment/verify.cjs --main-replay
```

The audit recompiles the app and compares transaction calldata, receipt status and block hashes, then checks runtime code hashes, configuration, event fields and task flags at each block. Historical state queries may require an archive node. The chain 400 audit uses the SDK HTTPS endpoint. The original broadcast used the earlier testnet RPC in the receipts.

At mainnet block 16,598,125 we called the deployed contract again without broadcasting. Replaying the consumed task returned false. The changed claim on the second task returned false. Restoring its correct output while keeping that same task ID returned true. The [raw calls](mainnet-checks.json) isolate the effect of changing only the claimed digest. These checks left the rejected task unused.

The separate [mainnet simulation](mainnet-call.json) ran at chain 2404 block 16,598,056. In one eth_call it created the application, accepted the original, rejected the changed output, checked both task flags, rejected a replay and accepted a corrected retry. The six results were true, false, true, false, false, true. This simulation alone left no state. [Testnet simulation](me-call.json) used the same calldata at block 5,892,890.

[ME SDK network configuration](https://github.com/openmetaearth/meta-earth-js-sdk/blob/29e674d4e865a75817b168d5fae9a3c4ca22879d/src/config/define.ts) · [Upstream application source](https://github.com/trustless-ai/flashprove-onchain-verifier/blob/5d1afd74a6537473b8ee252398cf15be2da7a110/contracts/src/examples/ExampleAgentVerifier.sol). Harbor.sol installs the pinned SP1 verifier and adapter in one constructor and applies the fixture policy.

## Compute acknowledgement

Deucalion A100 run, job 2278956.

Compute for this work was provided on Deucalion (CNCA/FCCN) under project 2026.00071.INOVIA.VERTICECRIATIVO, awarded by FCT through the BSC AI Factory.
