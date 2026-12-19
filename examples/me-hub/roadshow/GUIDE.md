# Onchain AI Inference Verifier
[Trustless AI](https://github.com/trustless-ai) · HARBOR

Play HARBOR-MiniMax.mp4 for the narrated demo with English captions. HARBOR.pptx includes speaker notes, clickable links and two transaction QR codes. The SRT is for editing or reusing captions. The assets folder pairs nine short examples with still images.

## Chapters
- 00:00 How can a contract check an AI result?
- 00:32 Proof size and gas
- 00:59 FlashProve, SP1 and Groth16
- 01:35 Llama 4 Maverick architecture with synthetic weights
- 02:23 ME Hub mainnet verification
- 03:16 Research in progress on checking shared intermediate values
- 03:56 From a mainnet prototype to a public verification network
- 04:23 Trustless AI and funding for GPU time and test machines

## Inspect the mainnet result
ME Hub chain 2404 · contract 0xa40a2fd7F96e0f65104A77D26832B0BB94A85b14

Both transactions succeeded and each used 375,000 gas. Check VerificationCompleted.valid to see the decision. The proof and input were identical. Each claim used a separate task ID.
- [A · Block 16,598,358](https://explorer.mec.me/en-US/transactions/01E8AD0C6E8D710F644AFBC8D055E429A45915A04B12038BC92C2742B6A84733) · digest ends in 92 · valid=true · task used
- [B · Block 16,598,360](https://explorer.mec.me/en-US/transactions/2641CC7E270E762F31EE784A13392C4CD2116B6E885CF7A8B0D979A37B6E6E6F) · digest ends in 93 · valid=false · task remains open

The corrected retry was a read-only call. This test checks consistency with the committed model and input. It does not establish the factual accuracy of a response. The [research direction](https://github.com/trustless-ai/zkIE) is separate from the deployed verifier.

[GPU benchmark](https://github.com/trustless-ai/flashprove-onchain-verifier/blob/v1.1.2/docs/end-to-end-gpu-fullsize-groth16.md) · [ME Hub implementation](https://github.com/trustless-ai/flashprove-onchain-verifier/tree/9e358ed00578196d6a30b96f1075f3f564e05de4/examples/me-hub)

English narration generated with MiniMax speech-2.8-hd, English_CalmWoman.

Compute for this work was provided on Deucalion (CNCA/FCCN) under project 2026.00071.INOVIA.VERTICECRIATIVO, awarded by FCT through the BSC AI Factory.
