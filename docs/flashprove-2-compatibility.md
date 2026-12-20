# FlashProve 2 compatibility and V2 adapter

Project base: `275bec9697e06a2ab15d136260e0fb469d5db471`. Upstream: `c0b901329435f3060a9b98720529ef1d5575ae69` (0.20.0). Upstream says 0.16.0 keys, commitments and proofs do not verify under 0.20.0. The existing FPV1 guest and contracts remain unchanged.

## What the score means

Under the upstream `spec/ENDS.md` section 3, each request has a public score `[G, K, E]`. Logits, noise and scores use units of 1/1024 nat. For the judged reply rows the proof authenticates that the sum of gaps, each clipped to 2.75 nats, is **at most** G; at most K gaps exceed the clip; E=1 additionally says the final gap is strictly under half a nat. The prover rounds G up to a listed grade. The score is bound through the receipt to the batch proof, and requests and both commitments must also be checked. It is not a token-by-token exact-match claim, an unbounded gap sum, proof of model identity, or a check of client group policy. Weights need their own trusted provenance.

## Independent V2 contract

`contracts/src/zk/v2/FlashProve2ZKVerifier.sol` is a proposed ERC-8274 adapter. Its deployed configuration fixes the SP1 verifier, program vkey, weights and safeguard commitment IDs, and an exclusive threshold for G in the same 1/1024 nat units. It returns true only if SP1 accepts the bundle for that vkey, the statement matches the configured domain, input and output hashes and both commitments, `verified` is true, E is 0 or 1, and **G < threshold**. K and E are authenticated fields, but this adapter does not impose a K or E policy. In particular a small clipped sum bound alone does not limit the magnitude or number of gaps above the clip. The immutable configuration is reflected in `proofProfile()`; metadata must contain the same fixed vkey and cannot choose a threshold.

The proposed V2 public values are exactly `abi.encode(Statement)` (nine 32-byte ABI words), in this order: `bytes32 domain`, `bytes32 inputDigest`, `bytes32 outputDigest`, `bytes32 weightsCommitment`, `bytes32 safeguardCommitment`, `uint256 gapBound`, `uint256 clippedCountBound`, `uint256 ending`, `bool verified`. The domain is `keccak256("FlashProve2/SP1/G-bound/v1")`. The outer evidence is `abi.encode(bytes publicValues, bytes sp1Proof)` and metadata is `abi.encode(bytes32 programVKey)`.

## Experimental SP1 guest

 `zkvm-prover-v2` contains a separate SP1 6.10.0 guest and an execution-only test harness. Its verifier core is vendored unchanged from upstream commit `c0b901329435f3060a9b98720529ef1d5575ae69`, including the two upstream third-party source files and notices. It calls the upstream verifier for the weights and safeguard commitment proofs and one batch/client proof before committing the public statement. It supports one client, without linked commitments, a shared layout or veiled clients; it does not evaluate client group policy. The guest derives G, K and E from the authenticated score class and reply length, not from a caller-supplied bound.

Build the guest with `FP2_PROGRAM_DIR` pointing to a trusted directory containing `plan`, `weights.program`, `safeguard.program` and `batch.program`. The build script checks the plan's fixed upstream source sum and program digests, then writes those same in-memory program bytes and the toy flag derived from that same plan into its output directory. The guest embeds those outputs into its ELF, bound by its program vkey. Cargo tracks the input paths and `FP2_PROGRAM_DIR` for rebuilds. This check does not establish that a plan, model or safeguard is suitable: deployment must independently review and pin the actual program vkey, plan and commitment IDs. For the stored upstream toy plan, the guest commits `verified=false` so the adapter rejects it. This toy check is not a substitute for approving trusted deployment inputs.

The input digest is SHA-256 over `FlashProve2/input-v1` followed by a zero byte, the number of input words as a big-endian u64, then each input word as a big-endian u32. The words are the authenticated request prompt after its score-class word (seed, temperature and prompt). The output digest uses the same encoding with domain `FlashProve2/output-v1` and the reply words. Consumers must use these exact encodings.

This is not yet an end-to-end production verification: no trusted production V2 plan, program vkey or matching existing SP1 outer proof was available for validation. A valid SP1 proof for a different or incorrectly configured program does not authenticate this statement. The guest and deployment configuration need independent review, and an existing compatible production outer proof must be tested before a production claim. No outer proof was generated here. The official native verifier uses the pinned upstream nightly, whereas the guest uses SP1's 64-bit custom Rust compiler; running this sample does not establish general equivalence or transfer upstream's formal guarantees to the wrapper.

## Evidence

The checked-in 0.16.0 real example was accepted by `fp-host`, exit 0, `YES`, with timing-normalized output equal to the checked-in golden. A changed proof byte was rejected with `NO: proof-refused`; a wrong commitment ID with `NO: model-statement`; both exit 1 and match their checked-in goldens. The key, leaf and request stage test passed. No proof was generated.

Foundry contract suite: 81 tests passed, including five V2 adapter tests and existing V1 tests. The V2 tests use synthetic public values and a mock SP1 verifier to check threshold boundaries, bindings, malformed input, invalid configuration and failure propagation. They do not establish that a real proof authenticates G. The existing contract tests also use mock verifiers; they are not a new on-chain replay of a real outer proof.

The SP1 guest was built with the SP1 6.10.0 64-bit toolchain and run in SP1's execution-only runner against the same stored toy proof and independent request. It accepted the proof and emitted the expected 288-byte statement with G=0, K=0, E=0 and `verified=false` (870,538,053 guest cycles). Mutating the batch proof, weights commitment ID, request, or score class made the guest fail before committing public values. These are executions, not SP1 proofs. The toy uses weak parameters and synthetic keys, and proves no production claim. No matching V2 SP1 outer proof or chain verification was available or generated.

### Build-time check and execution-only comparison

Against PR head `6a1526e7714656bc036943d971b596af0fd6d685`, the original stored toy proof executed in 870,538,053 SP1 guest cycles before this change and 848,963,839 cycles after it (21,574,214 fewer, about 2.48%). Both returned G=0, K=0, E=0 and `verified=false`; these are execution-only results, not outer proofs. The modified guest also rejected the existing batch-proof, weights-ID, request and score-class mutation controls before committing public values.

For the same toy program inputs, `cargo prove vkey` produced `0x0057b9de5caf511e67ee317736acc66e0d634a7fb4d7c271ca0f569efb695e44` before and `0x0029a635f4a5cbf742915a6b7f64efba300f2a7969019d7ca13ae6a14bd8577f` after. Corresponding ELF SHA-256 values were `d4d500d55819d93c0f4e81ec02a879719322f4f8a485db7b2e53f34c54d3a686` and `c1c08fe49c36650041d79b616f2fc1219cb1efa9c9e08889d973a96305b6cba5`. This toy vkey is not production configuration; changing the ELF changes the vkey and requires the matching verifier configuration.

The build-script check accepted the original toy plan and programs, emitted byte-for-byte identical program files and `TOY=true`, and rejected a separately modified plan or any of the three separately modified program files. This confirms these checked inputs for this test; it does not establish trust in the production plan or prevent a compromised build environment from changing outputs. The only guest output found was the required public-values commitment; it remains unchanged. No vendored core, protocol constraint or interface field was modified.

### Reproducing guest execution

Use the SP1 6.10.0 64-bit toolchain and the checked-in Cargo lockfile. Set `FP2_PROGRAM_DIR` to the upstream stored toy program directory named in the native example below, then from `zkvm-prover-v2` run `cargo prove build --locked -p guest-v2 --binaries guest-v2` and `cargo build --locked --release -p host-v2`. The execution-only harness takes the resulting guest ELF, the upstream checkout root and one mode: `original`, `tampered`, `wrong-id`, `wrong-request`, or `wrong-class`. For example, `host-v2 <guest-elf> <upstream-root> original`. Negative modes mutate inputs in memory and assert guest failure with no public values; none calls a prover. Builds and execution require the matching SP1 toolchain and dependencies, and the toy data must already exist in the upstream checkout.

### Upstream 0.20.0 native toy, independently numbered client request

The upstream `proved` plain native verifier was built with pinned `nightly-2026-02-27` (rustc `6a979b3e32522049d0acb4a47f7ae44b7c8abfd5`); executable SHA-256 `60b32442989b8b9292e367db7b550dfc107bbc3fe55f39aa18335abe3c86cfa6` matches upstream `SUMS`. Stored batch proof SHA-256 was `5e3127ebb1ed43c083d8dc2d1ea1aa983202f71ae17d98b386f76426f6820e36`. The plan digest, checked against `proved/programs.sums`, was `61598a72a6b229eff0b5fc5332385fcee0fac8e9a4962eebda24eeb8cdd0501a`; commitment IDs were the two values in `examples/stored/ids`. These test trust inputs came from the same upstream toy distribution, not an independent production trust source.

The direct `fv verify` call used upstream `proved/stored/a768f90d7e54447d76ca2cb218faa63f6e8ec1365c93c9f208c85f4b754ff096`, `plan=<digest>`, `toy=yes`, `gid=<safeguard ID>`, `id=<weights ID>`, the stored weights and safeguard proofs and names, `receipts=examples/stored/given/receipts`, `batch=examples/stored/given/proof`, and `requests` made from the independent `examples/stored/requests` by adding `"number": 0` for its sole receipt. The unchanged request file produced exit 3, `NO VERDICT: request 1 can't be read`: `fv` requires the number supplied by its higher-level caller. Adding the number was the only request change; no proof was regenerated.

The original proof returned exit **5** and printed `slot 0: YES, m 4, G 0, K 0, E 0, NOT PASSED, bits 7`, followed by:

> YES: 1 clients, of which 0 passed, and 0 slots without texts, on a toy, which proves nothing. Bits of judges and their flag aren't checked here

The verifier accepted the toy proofs and returned their sample score, but this direct call did **not** yield a passing client-policy verdict. Groups, judges and their flag were not checked. A copy of the stored batch proof with byte 1,000,000 XOR 1 returned exit **1**, `NO: a path does not lead to its root (src/tree_paths.rs:80:9)`, using the same request and inputs. This is a native toy check, not an SP1 or on-chain result, and says nothing about production soundness.
