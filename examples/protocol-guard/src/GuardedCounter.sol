// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {CredibleBlockGuard} from "../../../src/CredibleBlockGuard.sol";
import {ICredibleRegistry} from "../../../src/interfaces/ICredibleRegistry.sol";

contract GuardedCounter is CredibleBlockGuard {
    uint256 public count;

    constructor(ICredibleRegistry registry) CredibleBlockGuard(registry) {}

    function bump() external onlyCredibleBlock {
        count++;
    }
}
