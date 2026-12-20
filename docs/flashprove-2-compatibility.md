# FlashProve 2 compatibility and V2 adapter

Project base: `275bec9697e06a2ab15d136260e0fb469d5db471`. Upstream: `c0b901329435f3060a9b98720529ef1d5575ae69` (0.20.0). Upstream says 0.16.0 keys, commitments and proofs do not verify under 0.20.0. The existing FPV1 guest and contracts remain unchanged.

## What the score means

Under the upstream `spec/ENDS.md` section 3, each request has a public score `[G, K, E]`. Logits, noise and scores use units of 1/1024 nat. For the judged reply rows the proof authenticates that the sum of gaps, each clipped to 2.75 nats, is **at most** G; at most K gaps exceed the clip; E=1 additionally says the final gap is strictly under half a nat. The prover rounds G up to a listed grade. The score is bound through the receipt to the batch proof, and requests and both commitments must also be checked. It is not a token-by-token exact-match claim, an unbounded gap sum, proof of model identity, or a check of client group policy. Weights need their own trusted provenance.

## Independent V2 contract

`contracts/src/zk/v2/FlashProve2ZKVerifier.sol` is a proposed ERC-8274 adapter. Its deployed configuration fixes the SP1 verifier, program vkey, weights and safeguard commitment IDs, and an inclusive maximum G in the same 1/1024 nat units. It returns true only if SP1 accepts the bundle for that vkey, the statement matches the configured domain, input and output hashes and both commitments, `verified` is true, E is 0 or 1, and **G <= maximum**. K and E are authenticated fields, but this adapter does not impose a K or E policy. In particular a small clipped sum bound alone does not limit the magnitude or number of gaps above the clip. The immutable configuration is reflected in `proofProfile()`; metadata must contain the same fixed vkey and cannot choose a threshold.

The proposed V2 public values are exactly `abi.encode(Statement)` (nine 32-byte ABI words), in this order: `bytes32 domain`, `bytes32 inputDigest`, `bytes32 outputDigest`, `bytes32 weightsCommitment`, `bytes32 safeguardCommitment`, `uint256 gapBound`, `uint256 clippedCountBound`, `uint256 ending`, `bool verified`. The domain is `keccak256("FlashProve2/SP1/G-bound/v1")`. The outer evidence is `abi.encode(bytes publicValues, bytes sp1Proof)` and metadata is `abi.encode(bytes32 programVKey)`.

**This is not yet an end-to-end FlashProve 2 verifier.** No V2 SP1 guest or matching vkey is supplied. A trusted guest must verify the actual upstream protocol, authenticate one specified client request and reply, both configured commitments and the corresponding receipt/score under independently trusted verifier programs, and commit the exact values above only for that verified request. The guest must reject toy or untrusted keys, missing or unverified commitment checks, and no-verdict/error paths; it must bind the program, model, safeguard, request, reply and the selected receipt to the same verified batch. The input/output hash definitions must be agreed and implemented in that guest and consumer. `verified` is meaningful only because such a correctly implemented program commits it under the configured vkey; the constructor cannot establish this. Select the actual SP1 verifier and audited vkey as trusted deployment configuration. A valid SP1 proof for an arbitrary or incorrectly written program is not evidence of a FlashProve 2 statement. Do not deploy this adapter as a production verifier until that binding, guest and real outer proof are independently reviewed and validated. A value supplied only by the proof submitter is insufficient.

## Evidence

The checked-in 0.16.0 real example was accepted by `fp-host`, exit 0, `YES`, with timing-normalized output equal to the checked-in golden. A changed proof byte was rejected with `NO: proof-refused`; a wrong commitment ID with `NO: model-statement`; both exit 1 and match their checked-in goldens. The key, leaf and request stage test passed. No proof was generated.

Foundry contract suite: 81 tests passed, including five V2 adapter tests and existing V1 tests. The V2 tests use synthetic public values and a mock SP1 verifier to check threshold boundaries, bindings, malformed input, invalid configuration and failure propagation. They do not establish that a real proof authenticates G. The existing contract tests also use mock verifiers; they are not a new on-chain replay of a real outer proof.

The 0.20.0 repository includes a stored toy proof for a synthetic model with weak parameters, not a full-size proof or key. A toy acceptance demonstrates only execution of that example. No matching V2 outer proof has been verified, and no outer proof was generated.

### Upstream 0.20.0 native toy, independently numbered client request

The upstream `proved` plain native verifier was built with pinned `nightly-2026-02-27` (rustc `6a979b3e32522049d0acb4a47f7ae44b7c8abfd5`); executable SHA-256 `60b32442989b8b9292e367db7b550dfc107bbc3fe55f39aa18335abe3c86cfa6` matches upstream `SUMS`. Stored batch proof SHA-256 was `5e3127ebb1ed43c083d8dc2d1ea1aa983202f71ae17d98b386f76426f6820e36`. The plan digest, checked against `proved/programs.sums`, was `61598a72a6b229eff0b5fc5332385fcee0fac8e9a4962eebda24eeb8cdd0501a`; commitment IDs were the two values in `examples/stored/ids`. These test trust inputs came from the same upstream toy distribution, not an independent production trust source.

The direct `fv verify` call used upstream `proved/stored/a768f90d7e54447d76ca2cb218faa63f6e8ec1365c93c9f208c85f4b754ff096`, `plan=<digest>`, `toy=yes`, `gid=<safeguard ID>`, `id=<weights ID>`, the stored weights and safeguard proofs and names, `receipts=examples/stored/given/receipts`, `batch=examples/stored/given/proof`, and `requests` made from the independent `examples/stored/requests` by adding `"number": 0` for its sole receipt. The unchanged request file produced exit 3, `NO VERDICT: request 1 can't be read`: `fv` requires the number supplied by its higher-level caller. Adding the number was the only request change; no proof was regenerated.

The original proof returned exit **5** and printed `slot 0: YES, m 4, G 0, K 0, E 0, NOT PASSED, bits 7`, followed by:

> YES: 1 clients, of which 0 passed, and 0 slots without texts, on a toy, which proves nothing. Bits of judges and their flag aren't checked here

The verifier accepted the toy proofs and returned their sample score, but this direct call did **not** yield a passing client-policy verdict. Groups, judges and their flag were not checked. A copy of the stored batch proof with byte 1,000,000 XOR 1 returned exit **1**, `NO: a path does not lead to its root (src/tree_paths.rs:80:9)`, using the same request and inputs. This is a native toy check, not an SP1 or on-chain result, and says nothing about production soundness.
