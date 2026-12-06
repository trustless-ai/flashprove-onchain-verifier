// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestBase} from "./utils/TestBase.sol";
import {AnchoredAgentVerifier} from "../src/examples/AnchoredAgentVerifier.sol";
import {ModelCommitmentAnchor} from "../src/anchor/ModelCommitmentAnchor.sol";
import {IModelCommitmentAnchor} from "../src/interfaces/IModelCommitmentAnchor.sol";
import {IProofVerifier} from "../src/interfaces/IProofVerifier.sol";
import {MockSP1Verifier} from "../src/mocks/MockSP1Verifier.sol";
import {FlashProveZKVerifier} from "../src/zk/FlashProveZKVerifier.sol";

contract AnchoredAgentVerifierTest is TestBase {
    MockSP1Verifier private mock;
    FlashProveZKVerifier private sp1;
    ModelCommitmentAnchor private registry;
    AnchoredAgentVerifier private agentVerifier;

    bytes32 private constant VKEY = keccak256("program-vkey");
    bytes32 private constant COMMITMENT_ID = keccak256("flashprove-commitment");
    bytes32 private constant DIGEST = keccak256("anchor digest");
    bytes32 private constant INPUT = keccak256("model input");
    bytes32 private constant RESULT = keccak256("result-v1 line");
    bytes32 private constant AGENT = bytes32(uint256(uint160(address(0xA11CE))));
    bytes private constant PLACEHOLDER = "FP-PLACEHOLDER-PROOF";
    address private constant ANCHORER = address(0xA9C409E);
    address private constant OTHER_ANCHORER = address(0x07E7);

    function setUp() public {
        mock = new MockSP1Verifier(true);
        mock.setExpectedProgramVKey(VKEY);
        sp1 = new FlashProveZKVerifier(address(mock));
        registry = new ModelCommitmentAnchor();
        bytes32[] memory agents = new bytes32[](1);
        agents[0] = AGENT;
        agentVerifier = new AnchoredAgentVerifier(
            IProofVerifier(address(sp1)),
            abi.encode(VKEY),
            COMMITMENT_ID,
            (1 << 1) | (1 << 2),
            true,
            agents,
            IModelCommitmentAnchor(address(registry)),
            ANCHORER
        );
    }

    function proofFor(bytes32 commitmentId) private pure returns (bytes memory) {
        return abi.encode(buildPublicValues(1, 0, 0, commitmentId, INPUT, RESULT), PLACEHOLDER);
    }

    function anchorAs(address who, bytes32 commitmentId) private {
        vm.startPrank(who);
        registry.anchor(commitmentId, DIGEST, "ipfs://artifacts");
        vm.stopPrank();
    }

    function test_rejects_a_valid_proof_when_the_commitment_is_not_anchored() public {
        (bool valid,) =
            agentVerifier.verify(keccak256("t1"), AGENT, INPUT, RESULT, proofFor(COMMITMENT_ID));
        assertFalse(valid, "accepted without an anchor");
    }

    function test_accepts_when_the_chosen_anchorer_holds_a_live_anchor() public {
        anchorAs(ANCHORER, COMMITMENT_ID);
        (bool valid,) =
            agentVerifier.verify(keccak256("t2"), AGENT, INPUT, RESULT, proofFor(COMMITMENT_ID));
        assertTrue(valid, "rejected an anchored, valid proof");
    }

    function test_an_anchor_by_another_anchorer_does_not_count() public {
        anchorAs(OTHER_ANCHORER, COMMITMENT_ID);
        (bool valid,) =
            agentVerifier.verify(keccak256("t3"), AGENT, INPUT, RESULT, proofFor(COMMITMENT_ID));
        assertFalse(valid, "accepted an anchor from an anchorer it did not choose");
    }

    function test_revocation_stops_verification_at_once() public {
        anchorAs(ANCHORER, COMMITMENT_ID);
        (bool before_,) =
            agentVerifier.verify(keccak256("t4"), AGENT, INPUT, RESULT, proofFor(COMMITMENT_ID));
        assertTrue(before_, "control: live anchor");
        vm.startPrank(ANCHORER);
        registry.revoke(COMMITMENT_ID, "recalled");
        vm.stopPrank();
        (bool after_,) =
            agentVerifier.verify(keccak256("t5"), AGENT, INPUT, RESULT, proofFor(COMMITMENT_ID));
        assertFalse(after_, "accepted after revocation");
    }

    function test_the_commitment_id_comparison_still_applies_beside_the_anchor() public {
        bytes32 other = keccak256("another-commitment");
        anchorAs(ANCHORER, other); // anchored, but not the commitment this deployment verifies
        (bool valid,) = agentVerifier.verify(keccak256("t6"), AGENT, INPUT, RESULT, proofFor(other));
        assertFalse(valid, "an anchored but different commitment ID passed");
    }

    function test_a_rejected_attempt_does_not_consume_the_task() public {
        bytes32 task = keccak256("t7");
        (bool first,) = agentVerifier.verify(task, AGENT, INPUT, RESULT, proofFor(COMMITMENT_ID));
        assertFalse(first, "control: not anchored yet");
        anchorAs(ANCHORER, COMMITMENT_ID);
        (bool second,) = agentVerifier.verify(task, AGENT, INPUT, RESULT, proofFor(COMMITMENT_ID));
        assertTrue(second, "task was consumed by the failed attempt");
    }
}
