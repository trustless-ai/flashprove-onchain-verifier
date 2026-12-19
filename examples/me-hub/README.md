# FlashProve on ME Hub

See the [HARBOR roadshow](roadshow/) for the English demo script, presentation and video build instructions.

## Full-size synthetic inference on ME Hub

The [December 12 GPU run](../../docs/end-to-end-gpu-fullsize-groth16.md) produced a 356-byte Groth16 proof for a full-size synthetic fixture. We deployed a second [ExampleAgentVerifier](../../contracts/src/examples/ExampleAgentVerifier.sol) on each network with that run's program key and model commitment. Each instance reuses its network's SP1 verifier and adapter. The agent ID allowlist alone does not authenticate senders. No funds are settled by the application.

**Mainnet, chain 2404** · `0xa40a2fd7F96e0f65104A77D26832B0BB94A85b14` · [Raw receipts](me-deployment/fullsize-2404.json)

| Action | Block | Event valid | Task used | Gas used |
| --- | ---: | --- | --- | ---: |
| [Deployment](https://explorer.mec.me/en-US/transactions/19A8D11FECEC88235C3FBD83D66D3862F52A9C7D9F47D06F7861D7D014B7F71F) | 16,598,356 | — | — | 914,945 |
| [Original output](https://explorer.mec.me/en-US/transactions/01E8AD0C6E8D710F644AFBC8D055E429A45915A04B12038BC92C2742B6A84733) | 16,598,358 | true | true | 375,000 |
| [One-bit output change](https://explorer.mec.me/en-US/transactions/2641CC7E270E762F31EE784A13392C4CD2116B6E885CF7A8B0D979A37B6E6E6F) | 16,598,360 | false | false | 375,000 |

**Testnet, chain 400** · `0xC1eCa4bD735bAC6AA14F404c8E49d70168ad7dd5` · [Raw receipts](me-deployment/fullsize-400.json)

| Action | Block | Event valid | Task used | Gas used |
| --- | ---: | --- | --- | ---: |
| Deployment | 5,893,273 | — | — | 914,945 |
| Original output | 5,893,274 | true | true | 375,000 |
| One-bit output change | 5,893,275 | false | false | 375,000 |

Both verification transactions used fresh task IDs, the same input and the same proof. Only the original consumed its task. At each final block, three additional read-only calls rejected a replay, rejected the changed digest and accepted the corrected digest on the same second task. The [native transaction mapping](me-deployment/fullsize-explorer.json) links explorer records to EVM hashes.

Run the commands below from `examples/me-hub` with Node 22.12+ and npm. The script recompiles the application, compares deployment and verification calldata, reads contract configuration and checks the event and task flag at each recorded block. It requires historical RPC access. It never signs a transaction.

```sh
npm ci --prefix site --ignore-scripts
node me-deployment/fullsize-app.cjs 400
node me-deployment/fullsize-app.cjs 2404
```

## Original small fixture

The [mainnet and testnet records](me-deployment/README.md) contain the contract addresses, original receipts and independent checks. On ME Hub mainnet (chain 2404), [the application](https://explorer.mec.me/en-US/accountDetails/me1cfhn2v6ymlclwjygezm6xuy92jn8myur98eezd) accepted the published small synthetic result and rejected a one-bit change to the output digest. Both transactions completed successfully. Read the event field `VerificationCompleted.valid` and the task flag to distinguish the decisions.

| ME Hub explorer | Block | Task used |
| --- | ---: | --- |
| [Deployment](https://explorer.mec.me/en-US/transactions/D0DC01BFA88FCB0D9052EA104A2E68F926324A699EBF53D3480045A948F55BDF) | 16598121 | N/A |
| [Original](https://explorer.mec.me/en-US/transactions/6D4093EC8E72ABBDEC6AF5D655DF87CA3BB6935B06DE48606D0A6087CC1B3D91) | 16598123 | true |
| [Changed output](https://explorer.mec.me/en-US/transactions/B3AFA08FD7366098A4EB588111ACFB3725FD7FABC7D87C0E2F50804780FE2E1A) | 16598125 | false |

The explorer links use native Hub transaction hashes. The JSON receipts use EVM hashes.

## Reproduce

Open `site/dist/index.html` locally for the browser demo or run `python3 serve.py` from this directory. The interactive demo uses the small fixture. The [video](site/dist/files/flashprove-roadshow.mp4) and [slides](site/dist/files/FlashProve-HARBOR.pptx) show the full-size synthetic experiment on ME Hub mainnet and the three-stage roadmap. See the [full-size report](../../docs/end-to-end-gpu-fullsize-groth16.md) for the completed larger run.

From this directory with Node 22.12+ and npm, run the following commands. After installation the first group works offline.

```sh
npm ci --prefix site --ignore-scripts
npm run build --prefix site
node evidence/rebuild.cjs
node me-deployment/fullsize.cjs --offline
```

These network checks are read-only and require historical RPC state. They use no wallet.

```sh
node me-deployment/verify.cjs --main-audit
node me-deployment/verify.cjs --audit
node me-deployment/check-mainnet.cjs
node me-deployment/fullsize.cjs
```

The signed deployment uses the [November 29 bundle](../../docs/runs/2026-11-29-gpu-a100/). The audit compiles [Harbor.sol](me-deployment/Harbor.sol) with the repository's agent verifier and checks the pinned Solidity sources against the working tree. Rebuilding requires the original compiler source paths to preserve bytecode metadata.

The [December 12 bundle](../../docs/runs/2026-12-12-gpu-a100-fullsize/) uses a different program key and model commitment. `fullsize.cjs` tests that proof in a local EVM and directly against the deployed stateless adapter at mainnet block 16598125. It expects true, false and false for the original, changed output and changed proof. These are read-only calls. The original application retains the small fixture policy. The separate full-size deployments above enforce the new policy. Neither example establishes production model quality or authenticates a caller by agent ID.

## Compute acknowledgement

Compute for this work was provided on Deucalion (CNCA/FCCN) under project 2026.00071.INOVIA.VERTICECRIATIVO, awarded by FCT through the BSC AI Factory.
