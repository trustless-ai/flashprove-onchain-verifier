// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IModelCommitmentAnchor} from "../interfaces/IModelCommitmentAnchor.sol";
import {IProofVerifier} from "../interfaces/IProofVerifier.sol";
import {FlashProvePublicValues} from "../libraries/FlashProvePublicValues.sol";
import {ExampleAgentVerifier} from "./ExampleAgentVerifier.sol";

/// @title AnchoredAgentVerifier — ExampleAgentVerifier plus the on-chain anchor check
/// @notice The README's "both checks" wiring, side by side in one place: a proof is accepted only if
///         every ExampleAgentVerifier check passes (commitment ID equals the configured one, verdict in
///         the mask, call status, input and result-v1 digests) AND the block's commitment ID is
///         `isAnchored(anchorer, commitmentId)` under the one anchorer this deployment trusts.
///         A revoked anchor stops verification at once.
///
///         This is check 1 of the README's two. It proves only that the chosen anchorer holds a live
///         anchor for the ID; it binds no artifact bytes. Check 2 stays with the client: hash the
///         downloaded artifacts and compare with `isLive(anchorer, commitmentId, digest)` or
///         `scripts/recompute-anchor.py --expect <anchorDigest>`.
contract AnchoredAgentVerifier is ExampleAgentVerifier {
    /// @notice The anchor registry consulted on every verification.
    IModelCommitmentAnchor public immutable anchorRegistry;
    /// @notice The anchorer whose anchors this deployment accepts.
    address public immutable anchorer;

    constructor(
        IProofVerifier verifier_,
        bytes memory metadata_,
        bytes32 commitmentId_,
        uint16 acceptedVerdicts_,
        bool requireStatusZero_,
        bytes32[] memory authorizedAgents_,
        IModelCommitmentAnchor anchorRegistry_,
        address anchorer_
    )
        ExampleAgentVerifier(
            verifier_,
            metadata_,
            commitmentId_,
            acceptedVerdicts_,
            requireStatusZero_,
            authorizedAgents_
        )
    {
        require(address(anchorRegistry_) != address(0), "FP-AAV: zero anchor registry");
        require(anchorer_ != address(0), "FP-AAV: zero anchorer");
        anchorRegistry = anchorRegistry_;
        anchorer = anchorer_;
    }

    /// @notice ExampleAgentVerifier's binding checks, then the anchor check on the SAME decoded
    ///         commitment ID the comparison used.
    function checkBinding(bytes calldata proof, bytes32 inputHash, bytes32 outputHash)
        public
        view
        override
        returns (bool)
    {
        if (!super.checkBinding(proof, inputHash, outputHash)) return false;
        (bytes memory publicValues,) = abi.decode(proof, (bytes, bytes));
        return anchorRegistry.isAnchored(
            anchorer, FlashProvePublicValues.decode(publicValues).commitmentId
        );
    }
}
