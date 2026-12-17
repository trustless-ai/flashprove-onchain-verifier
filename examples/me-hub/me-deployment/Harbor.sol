// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {OfficialBuild} from "OfficialBuild.sol";
import {ExampleAgentVerifier} from "flashprove/examples/ExampleAgentVerifier.sol";
import {FlashProveZKVerifier} from "flashprove/zk/FlashProveZKVerifier.sol";

function install(bytes memory init) returns (FlashProveZKVerifier) {
    require(keccak256(init) == OfficialBuild.DIGEST, "SP1 build");
    address sp1;
    assembly { sp1 := create(0, add(init, 32), mload(init)) }
    require(sp1.code.length > 0, "SP1 deployment");
    return new FlashProveZKVerifier(sp1);
}

function allow(bytes32 agent) pure returns (bytes32[] memory ids) {
    ids = new bytes32[](1);
    ids[0] = agent;
}

contract HarborVerifier is ExampleAgentVerifier {
    constructor(bytes memory init, bytes32 key, bytes32 commitment, bytes32 agent)
        ExampleAgentVerifier(install(init), abi.encode(key), commitment, 2, true, allow(agent)) {}
}

// Creation-call harness only. Exercise the identical deployment bytes and calls
// in one EVM state. Repeat the accepted task, then retry the rejected task.
contract Rehearsal {
    constructor(bytes memory creation, bytes memory good, bytes memory bad) {
        address target;
        assembly { target := create(0, add(creation, 32), mload(creation)) }
        require(target.code.length > 0, "application deployment");
        HarborVerifier app = HarborVerifier(target);
        bytes32 a;
        bytes32 b;
        assembly {
            a := mload(add(good, 36))
            b := mload(add(bad, 36))
        }
        require(a != b);
        bool[6] memory checks;
        checks[0] = run(target, good);
        checks[1] = run(target, bad);
        checks[2] = app.usedTasks(a);
        checks[3] = app.usedTasks(b);
        checks[4] = run(target, good);
        assembly { mstore(add(good, 36), b) }
        checks[5] = run(target, good);
        bytes memory result = abi.encode(checks);
        assembly { return(add(result, 32), mload(result)) }
    }

    function run(address target, bytes memory data) private returns (bool) {
        (bool success, bytes memory reply) = target.call(data);
        require(success, "verify reverted");
        (bool valid,) = abi.decode(reply, (bool, bytes32));
        return valid;
    }
}
