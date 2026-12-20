// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {ISP1Verifier} from "../src/interfaces/ISP1Verifier.sol";
import {FlashProve2ZKVerifier} from "../src/zk/v2/FlashProve2ZKVerifier.sol";
interface ReadVm {
 function readFileBinary(string calldata) external view returns (bytes memory);
 function readFile(string calldata) external view returns (string memory);
 function getCode(string calldata) external view returns (bytes memory);
}
contract ToyOuterTest {
 ReadVm constant vm = ReadVm(address(uint160(uint256(keccak256("hevm cheat code")))));
 bytes32 constant VK = 0x0029a635f4a5cbf742915a6b7f64efba300f2a7969019d7ca13ae6a14bd8577f;
 function test_validOuterStillRejectsToyStatement() public {
  bytes memory pv = vm.readFileBinary("public-values.bin");
  bytes memory proof = vm.readFileBinary("proof.bytes");
  require(keccak256(bytes(vm.readFile("vkey.txt"))) == keccak256(bytes("0x0029a635f4a5cbf742915a6b7f64efba300f2a7969019d7ca13ae6a14bd8577f")), "vkey fixture");
  require(pv.length == 288 && proof.length == 356, "unexpected lengths");
  FlashProve2ZKVerifier.Statement memory s = abi.decode(pv,(FlashProve2ZKVerifier.Statement));
  require(!s.verified && s.gapBound == 0, "unexpected toy statement");
  bytes memory bytecode = vm.getCode("SP1VerifierGroth16.sol:SP1Verifier");
  address backend;
  assembly { backend := create(0, add(bytecode,32), mload(bytecode)) }
  require(backend != address(0), "backend creation failed");
  ISP1Verifier(backend).verifyProof(VK,pv,proof);
  FlashProve2ZKVerifier adapter = new FlashProve2ZKVerifier(backend,VK,s.weightsCommitment,s.safeguardCommitment,1);
  require(!adapter.verify(s.inputDigest,s.outputDigest,abi.encode(VK),abi.encode(pv,proof)), "toy must fail adapter");
 }
}
