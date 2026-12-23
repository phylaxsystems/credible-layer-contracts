// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {DeployPhylaxSafeDeployer} from "../../script/DeployPhylaxSafeDeployer.s.sol";
import {PhylaxSafeDeployer} from "../../src/PhylaxSafeDeployer.sol";
import {PhylaxSafeDeployerTestBase} from "../utils/PhylaxSafeDeployerTestBase.sol";

/// @notice Runs the deploy script and one hand-over against the real CreateX and Safe 1.4.1 contracts
///         on an Ethereum mainnet fork. Skipped unless `ETHEREUM_EXECUTION_HTTPS_RPC_URL` is set. The
///         script's preflight checks the CreateX and Safe runtime hashes also used by the fixtures.
contract PhylaxSafeDeployerMainnetForkTest is PhylaxSafeDeployerTestBase {
    function setUp() public {
        string memory rpcUrl = vm.envOr("ETHEREUM_EXECUTION_HTTPS_RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(rpcUrl);
    }

    function test_ScriptDeploysAndHandsOver() public {
        _assertCanonicalProxyInitCodeHash();
        DeployPhylaxSafeDeployer script = new DeployPhylaxSafeDeployer();
        address owner = _createOwnerSafe("governor");
        PhylaxSafeDeployer deployer = script.deploy("ethereum-staging", makeAddr("broadcaster"), owner);
        assertEq(address(deployer), script.predictDeployer("ethereum-staging", owner));

        address platformSender = makeAddr("platformSender");
        vm.prank(owner);
        deployer.setSender(platformSender);

        bytes32 project = keccak256("fork project");
        (address signer, uint256 key) = makeAddrAndKey("signer");
        address predicted = deployer.predictSafe(project);
        vm.prank(platformSender);
        assertEq(deployer.deploySafe(project, signer, _signClaim(key, address(deployer), project, signer)), predicted);
        _assertSoleOwner(predicted, signer);
    }
}
