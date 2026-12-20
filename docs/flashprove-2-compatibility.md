# FlashProve 2 compatibility assessment

This is an assessment, not a FlashProve 2 implementation. The existing verifier and contracts remain on FlashProve 0.16.0.

- Project base: `275bec9697e06a2ab15d136260e0fb469d5db471`.
- FlashProve 2: `c0b901329435f3060a9b98720529ef1d5575ae69`, version 0.20.0.

## Compatibility boundary

Upstream states that 0.16.0 uses another protocol and its keys, commitments and proofs do not verify in 0.20.0. The existing `fp-core` is a port of the 0.16.0 C++ verifier; changing a version constant or merely accepting a new proof header would not implement the new verifier.

The existing SP1 guest commits the FPV1 public values and an input digest for the old policy, layout, key, entry, request, output, proof and commitment ID. Its result describes an exact-match claim. FlashProve 2 instead checks scores for batches against committed weights and safeguards; nonzero scores are not token-for-token exactness. The upstream client also relates the batch to independently trusted verifier programs, commitments and requests. An adapter must preserve those bindings and distinguish accepted proofs from policy outcomes, including incomplete or unjudged results. A boolean mapped from a score-based result into the old exact-match meaning would change the application claim.

The upstream 0.20.0 `proved` verifier is a separate Rust implementation; its executable and file-based input handling are not a drop-in `no_std` SP1 guest. The direct verifier is also a separate implementation with Unix, thread and architecture-specific code. A new guest must execute a compatible verification core, bind its programs and public statement, and commit versioned outputs. Its SP1 program vkey changes; an existing outer proof or vkey does not authenticate it. The precise public-values schema and contract/application policy require review before implementation; retain FPV1 and the old path unchanged.

## Verification and limits

On the project base, the checked-in 0.16.0 example was accepted by `fp-host`, exit 0, `YES`, and its output matched the checked-in golden after normalizing stage timing. A changed byte at offset 2072650 was rejected with `NO: proof-refused`, exit 1; a wrong commitment ID was rejected with `NO: model-statement`, exit 1. Both refusal outputs matched their checked-in goldens. The key, leaf and request stage test passed as well. No proof was generated.

The 0.20.0 upstream repository includes a stored toy proof for a synthetic model with weak parameters, not a full-size proof or key. Its toy result would demonstrate execution on the example, not production soundness or an SP1/on-chain 0.20.0 proof. No matching new outer proof has been verified. Do not treat the 0.16.0 result above as evidence of 0.20.0 compatibility.

A suitable next step is to agree on a separate versioned statement and public-values interface, then port or adapt the 0.20.0 verification core into the existing guest architecture, preserving the old path. Validate acceptance and rejection using upstream stored proof bytes and independently pinned programs, commitments and requests; validate any SP1 and on-chain path only when a matching pre-existing outer proof and vkey are available. Never regenerate a proof as part of this acceptance run.
