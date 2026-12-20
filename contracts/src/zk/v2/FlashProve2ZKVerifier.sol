// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC165} from "../../interfaces/IERC165.sol";
import {IProofVerifier} from "../../interfaces/IProofVerifier.sol";
import {ISP1Verifier} from "../../interfaces/ISP1Verifier.sol";

/// @notice ERC-8274 adapter for a single FlashProve 2 request and its authenticated G bound.
/// @dev The configured SP1 program must actually verify FlashProve 2, bind both commitments,
///      the client request and reply, and commit Statement exactly as specified here. No such
///      guest or production vkey is provided by this contract. See docs/flashprove-2-compatibility.md.
contract FlashProve2ZKVerifier is IProofVerifier, IERC165 {
    bytes32 public constant STATEMENT_DOMAIN = keccak256("FlashProve2/SP1/G-bound/v1");
    string public constant PROOF_SYSTEM = "zk/sp1";

    struct Statement {
        bytes32 domain;
        bytes32 inputDigest;
        bytes32 outputDigest;
        bytes32 weightsCommitment;
        bytes32 safeguardCommitment;
        uint256 gapBound;
        uint256 clippedCountBound;
        uint256 ending;
        bool verified;
    }

    address public immutable sp1Verifier;
    bytes32 public immutable programVKey;
    bytes32 public immutable weightsCommitment;
    bytes32 public immutable safeguardCommitment;
    /// @notice Exclusive upper threshold for G, in units of 1/1024 nat.
    uint256 public immutable gapThreshold;

    constructor(
        address verifier_,
        bytes32 vkey_,
        bytes32 weights_,
        bytes32 safeguard_,
        uint256 threshold_
    ) {
        require(verifier_.code.length != 0, "FP2: verifier has no code");
        require(
            vkey_ != bytes32(0) && weights_ != bytes32(0) && safeguard_ != bytes32(0),
            "FP2: zero configuration"
        );
        sp1Verifier = verifier_;
        programVKey = vkey_;
        weightsCommitment = weights_;
        safeguardCommitment = safeguard_;
        gapThreshold = threshold_;
    }

    /// @notice Metadata is the configured vkey as abi.encode(bytes32); it cannot override it.
    /// @dev G bounds a sum of gaps individually clipped at 2.75 nats; it does not bound the
    ///      unclipped sum or constrain K. The caller must not infer exact match or model identity.
    function verify(
        bytes32 inputHash,
        bytes32 outputHash,
        bytes calldata metadata,
        bytes calldata proof
    ) external view returns (bool) {
        // Incomplete checks must revert; an undecodable input is not an invalidity verdict.
        require(sp1Verifier.code.length != 0, "FP2: verifier has no code");
        require(metadata.length == 32, "FP2: metadata length");
        bytes32 suppliedVKey = abi.decode(metadata, (bytes32));
        (bytes memory values, bytes memory proofBytes) = abi.decode(proof, (bytes, bytes));
        require(values.length == 288, "FP2: values length");
        Statement memory s = abi.decode(values, (Statement));
        if (suppliedVKey != programVKey) return false;

        // The configured interface may be a gateway or any SP1-compatible backend, and no
        // fixed gas budget/backend identity is configured. Even an invalid-proof selector can
        // be ambiguous. Propagate every backend failure, including empty reverts and OOG.
        ISP1Verifier(sp1Verifier).verifyProof(programVKey, values, proofBytes);

        return s.domain == STATEMENT_DOMAIN && s.verified && s.ending <= 1
            && s.inputDigest == inputHash && s.outputDigest == outputHash
            && s.weightsCommitment == weightsCommitment
            && s.safeguardCommitment == safeguardCommitment && s.gapBound < gapThreshold;
    }

    function split(bytes calldata bundle) external pure returns (bytes memory, bytes memory) {
        return abi.decode(bundle, (bytes, bytes));
    }

    function decode(bytes calldata values) external pure returns (Statement memory) {
        require(values.length == 288, "FP2: values length");
        return abi.decode(values, (Statement));
    }

    function proofSystem() public pure returns (string memory) {
        return PROOF_SYSTEM;
    }

    function proofProfile() external view returns (bytes32) {
        return keccak256(
            abi.encode(
                PROOF_SYSTEM,
                STATEMENT_DOMAIN,
                address(this).codehash,
                sp1Verifier,
                programVKey,
                weightsCommitment,
                safeguardCommitment,
                gapThreshold
            )
        );
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return
            interfaceId == type(IProofVerifier).interfaceId
                || interfaceId == type(IERC165).interfaceId;
    }
}
