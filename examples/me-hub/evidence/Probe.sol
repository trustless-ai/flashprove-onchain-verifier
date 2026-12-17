// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OfficialBuild} from "OfficialBuild.sol";
import {FlashProveZKVerifier} from "flashprove/zk/FlashProveZKVerifier.sol";

/// A read-only RPC simulation executes this constructor and returns the inner
/// verifier's ABI boolean. No deployed address or signed transaction is needed.
contract Probe {
    constructor(bytes32 inputHash, bytes32 outputHash, bytes32 programVKey, bytes memory bundle, bytes memory officialInit) {
        require(keccak256(officialInit) == OfficialBuild.DIGEST);
        address sp1;
        assembly { sp1 := create(0, add(officialInit, 32), mload(officialInit)) }
        require(sp1.code.length > 0);
        FlashProveZKVerifier adapter = new FlashProveZKVerifier(address(sp1));
        bool accepted = adapter.verify(inputHash, outputHash, abi.encode(programVKey), bundle);
        bytes memory result = abi.encode(accepted);
        assembly { return(add(result, 32), 32) }
    }
}
