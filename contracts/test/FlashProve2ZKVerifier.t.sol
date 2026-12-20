// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestBase} from "./utils/TestBase.sol";
import {MockSP1Verifier} from "../src/mocks/MockSP1Verifier.sol";
import {FlashProve2ZKVerifier} from "../src/zk/v2/FlashProve2ZKVerifier.sol";

/// @dev These are policy/encoding tests with a mock SP1 verifier, not real proof verification.
contract FlashProve2ZKVerifierTest is TestBase {
    MockSP1Verifier private mock;
    FlashProve2ZKVerifier private verifier;
    bytes32 private constant VK = keccak256("vkey");
    bytes32 private constant WEIGHTS = keccak256("weights");
    bytes32 private constant GUARD = keccak256("guard");
    bytes32 private constant INPUT = keccak256("input");
    bytes32 private constant OUTPUT = keccak256("output");

    function setUp() public {
        mock = new MockSP1Verifier(true);
        mock.setExpectedProgramVKey(VK);
        verifier = new FlashProve2ZKVerifier(address(mock), VK, WEIGHTS, GUARD, 100);
    }

    function statement(uint256 g) private view returns (FlashProve2ZKVerifier.Statement memory s) {
        s = FlashProve2ZKVerifier.Statement(
            verifier.STATEMENT_DOMAIN(), INPUT, OUTPUT, WEIGHTS, GUARD, g, 2, 0, true
        );
    }

    function check(FlashProve2ZKVerifier.Statement memory s) private view returns (bool) {
        return
            verifier.verify(INPUT, OUTPUT, abi.encode(VK), abi.encode(abi.encode(s), hex"46502d50"));
    }

    function test_strictThreshold() public view {
        assertTrue(check(statement(99)), "below");
        assertFalse(check(statement(100)), "equal");
        assertFalse(check(statement(101)), "above");
    }

    function test_wrongStatementBindings() public view {
        FlashProve2ZKVerifier.Statement memory s = statement(0);
        s.inputDigest = bytes32(uint256(1));
        assertFalse(check(s), "input");
        s.inputDigest = INPUT;
        s.outputDigest = bytes32(uint256(1));
        assertFalse(check(s), "output");
        s.outputDigest = OUTPUT;
        s.weightsCommitment = bytes32(uint256(1));
        assertFalse(check(s), "weights");
        s.weightsCommitment = WEIGHTS;
        s.safeguardCommitment = bytes32(uint256(1));
        assertFalse(check(s), "safeguard");
        s.safeguardCommitment = GUARD;
        s.domain = bytes32(uint256(1));
        assertFalse(check(s), "domain");
        s.domain = verifier.STATEMENT_DOMAIN();
        s.verified = false;
        assertFalse(check(s), "unverified");
        s.verified = true;
        s.ending = 2;
        assertFalse(check(s), "ending");
    }

    function test_badProofAndMetadata() public {
        bytes memory values = abi.encode(statement(10));
        assertFalse(
            verifier.verify(INPUT, OUTPUT, abi.encode(VK), abi.encode(values, hex"00")), "bad proof"
        );
        assertFalse(
            verifier.verify(
                INPUT, OUTPUT, abi.encode(bytes32(uint256(1))), abi.encode(values, hex"46502d50")
            ),
            "wrong vkey"
        );
        assertFalse(
            verifier.verify(INPUT, OUTPUT, hex"", abi.encode(values, hex"46502d50")),
            "short metadata"
        );
        assertFalse(verifier.verify(INPUT, OUTPUT, abi.encode(VK), hex"01"), "bad bundle");
        assertFalse(
            verifier.verify(INPUT, OUTPUT, abi.encode(VK), abi.encode(hex"00", hex"46502d50")),
            "bad values"
        );
        mock.setAccept(false);
        assertFalse(check(statement(10)), "rejected verifier");
    }

    function test_badConfiguration() public {
        vm.expectRevert();
        new FlashProve2ZKVerifier(address(0), VK, WEIGHTS, GUARD, 100);
        vm.expectRevert();
        new FlashProve2ZKVerifier(address(mock), bytes32(0), WEIGHTS, GUARD, 100);
        vm.expectRevert();
        new FlashProve2ZKVerifier(address(mock), VK, bytes32(0), GUARD, 100);
        vm.expectRevert();
        new FlashProve2ZKVerifier(address(mock), VK, WEIGHTS, bytes32(0), 100);
        FlashProve2ZKVerifier exact =
            new FlashProve2ZKVerifier(address(mock), VK, WEIGHTS, GUARD, 0);
        FlashProve2ZKVerifier.Statement memory s = statement(0);
        assertFalse(
            exact.verify(INPUT, OUTPUT, abi.encode(VK), abi.encode(abi.encode(s), hex"46502d50")),
            "zero threshold must reject zero"
        );
    }

    function test_profileBindsConfiguration() public {
        FlashProve2ZKVerifier other =
            new FlashProve2ZKVerifier(address(mock), VK, WEIGHTS, GUARD, 101);
        assertTrue(verifier.proofProfile() != other.proofProfile(), "threshold must change profile");
    }
}
