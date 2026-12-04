// SPDX-License-Identifier: BUSL-1.1
pragma solidity >=0.7.0 <0.8.0;

import {
    CompatibilityFallbackHandler
} from "../../../../lib/safe-smart-account-1.3.0/contracts/handler/CompatibilityFallbackHandler.sol";

// Compile the unmodified upstream handler with 0.7.6, independently of the 0.8.20 tests.
contract CredibleSafeGuardSigningArtifacts130Test {
    function test_handlerArtifact() public {
        require(address(new CompatibilityFallbackHandler()) != address(0));
    }
}
