// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TestBase} from "./utils/TestBase.sol";
import {MockSP1Verifier} from "../src/mocks/MockSP1Verifier.sol";
import {FlashProve2ZKVerifier} from "../src/zk/v2/FlashProve2ZKVerifier.sol";

interface VmV2 {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
}

/// @dev Models ambiguous backend failures; these are not real proofs or attacks.
contract FailingSP1Verifier {
    error ProofInvalid();
    error InvalidProof();
    error BackendUnavailable();
    uint256 public mode;

    function setMode(uint256 m) external { mode = m; }
    function verifyProof(bytes32, bytes calldata, bytes calldata) external view {
        if (mode == 0) revert ProofInvalid();
        if (mode == 1) revert InvalidProof();
        if (mode == 2) revert BackendUnavailable();
        if (mode == 3) assembly { revert(0, 0) }
        // Simulate the callee exhausting its supplied budget.
        assembly { invalid() }
    }
}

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
        vm.expectRevert();
        verifier.verify(INPUT, OUTPUT, abi.encode(VK), abi.encode(values, hex"00"));
        assertFalse(
            verifier.verify(
                INPUT, OUTPUT, abi.encode(bytes32(uint256(1))), abi.encode(values, hex"46502d50")
            ),
            "wrong vkey"
        );
        vm.expectRevert();
        verifier.verify(INPUT, OUTPUT, hex"", abi.encode(values, hex"46502d50"));
        vm.expectRevert();
        verifier.verify(INPUT, OUTPUT, abi.encode(VK), hex"01");
        vm.expectRevert();
        verifier.verify(INPUT, OUTPUT, abi.encode(VK), abi.encode(hex"00", hex"46502d50"));

        // A wrong vkey does not mask malformed proof data.
        vm.expectRevert();
        verifier.verify(INPUT, OUTPUT, abi.encode(bytes32(uint256(1))), hex"01");

        // A 288-byte block can still contain an invalid ABI bool.
        assembly { mstore(add(values, 0x120), 2) }
        vm.expectRevert();
        verifier.verify(INPUT, OUTPUT, abi.encode(VK), abi.encode(values, hex"46502d50"));

        mock.setAccept(false);
        FlashProve2ZKVerifier.Statement memory valid = statement(10);
        vm.expectRevert();
        check(valid);
    }

    function test_insufficientCallerGasReverts() public view {
        bytes memory callData = abi.encodeCall(
            verifier.verify,
            (INPUT, OUTPUT, abi.encode(VK), abi.encode(abi.encode(statement(10)), hex"46502d50"))
        );
        (bool ok,) = address(verifier).staticcall{gas: 1000}(callData);
        assertFalse(ok, "insufficient caller budget must revert");
    }

    function test_missingBackendCodeReverts() public {
        FlashProve2ZKVerifier.Statement memory valid = statement(10);
        VmV2(address(vm)).etch(address(mock), hex"");
        vm.expectRevert();
        check(valid);
    }

    function test_ambiguousBackendFailuresRevert() public {
        FailingSP1Verifier failing = new FailingSP1Verifier();
        FlashProve2ZKVerifier target =
            new FlashProve2ZKVerifier(address(failing), VK, WEIGHTS, GUARD, 100);
        bytes memory callData = abi.encodeCall(
            target.verify,
            (INPUT, OUTPUT, abi.encode(VK), abi.encode(abi.encode(statement(10)), hex"46502d50"))
        );
        bytes4[3] memory selectors = [
            FailingSP1Verifier.ProofInvalid.selector,
            FailingSP1Verifier.InvalidProof.selector,
            FailingSP1Verifier.BackendUnavailable.selector
        ];
        for (uint256 i; i < 3; ++i) {
            failing.setMode(i);
            (bool success, bytes memory errorData) = address(target).staticcall(callData);
            assertFalse(success, "backend error must revert");
            assertEq(errorData, abi.encodeWithSelector(selectors[i]), "must propagate error");
        }
        failing.setMode(3);
        (bool ok, bytes memory reason) = address(target).staticcall(callData);
        assertFalse(ok, "empty revert must not become false");
        assertEq(reason.length, 0, "empty revert must stay empty");

        failing.setMode(4);
        (ok,) = address(target).staticcall{gas: 200000}(callData);
        assertFalse(ok, "backend gas exhaustion must revert");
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
