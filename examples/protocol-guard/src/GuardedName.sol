// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {CredibleBlockGuard} from "../../../src/CredibleBlockGuard.sol";
import {ICredibleRegistry} from "../../../src/interfaces/ICredibleRegistry.sol";

contract GuardedName is CredibleBlockGuard {
    string public name;

    constructor(ICredibleRegistry registry) CredibleBlockGuard(registry) {}

    function setName(string calldata newName) external onlyCredibleBlock {
        name = newName;
    }
}
