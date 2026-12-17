# FlashProve on ME Hub

The [mainnet and testnet records](me-deployment/README.md) contain the contract addresses, original receipts and independent checks. On ME Hub mainnet (chain 2404), [the application](https://explorer.mec.me/en-US/accountDetails/me1cfhn2v6ymlclwjygezm6xuy92jn8myur98eezd) accepted the published small synthetic result and rejected a one-bit change to the output digest. Both transactions completed successfully. Read the event field `VerificationCompleted.valid` and the task flag to distinguish the decisions.

| ME Hub explorer | Block | Task used |
| --- | ---: | --- |
| [Deployment](https://explorer.mec.me/en-US/transactions/D0DC01BFA88FCB0D9052EA104A2E68F926324A699EBF53D3480045A948F55BDF) | 16598121 | N/A |
| [Original](https://explorer.mec.me/en-US/transactions/6D4093EC8E72ABBDEC6AF5D655DF87CA3BB6935B06DE48606D0A6087CC1B3D91) | 16598123 | true |
| [Changed output](https://explorer.mec.me/en-US/transactions/B3AFA08FD7366098A4EB588111ACFB3725FD7FABC7D87C0E2F50804780FE2E1A) | 16598125 | false |

The explorer links use native Hub transaction hashes. The JSON receipts use EVM hashes.

## Reproduce

Open `site/dist/index.html` locally for the browser demo or run `python3 serve.py` from this directory. The interactive demo uses the small fixture. The video and slides describe that demonstration. See the [full-size report](../../docs/end-to-end-gpu-fullsize-groth16.md) for the completed larger run.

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

The [December 12 bundle](../../docs/runs/2026-12-12-gpu-a100-fullsize/) uses a different program key and model commitment. `fullsize.cjs` tests that proof in a local EVM and directly against the deployed stateless adapter at mainnet block 16598125. It expects true, false and false for the original, changed output and changed proof. These are read-only calls. The application remains configured for the small fixture. Neither example establishes production model quality or authenticates a caller by agent ID.

## Compute acknowledgement

Compute for this work was provided on Deucalion (CNCA/FCCN) under project 2026.00071.INOVIA.VERTICECRIATIVO, awarded by FCT through the BSC AI Factory.
