// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployPhylaxSafeDeployer} from "../../script/DeployPhylaxSafeDeployer.s.sol";
import {PhylaxSafeDeployer} from "../../src/PhylaxSafeDeployer.sol";
import {CanonicalSafe141} from "../utils/CanonicalSafe141.sol";

interface ISafeOwners {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
}

/// @notice Runs the deploy script and one hand-over against the real CreateX and Safe 1.4.1 contracts
///         on an Ethereum mainnet fork. Skipped unless `ETHEREUM_EXECUTION_HTTPS_RPC_URL` is set.
contract PhylaxSafeDeployerMainnetForkTest is Test {
    function setUp() public {
        string memory rpcUrl = vm.envOr("ETHEREUM_EXECUTION_HTTPS_RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(rpcUrl);
    }

    function test_CanonicalCodeHashesAndHandOver() public {
        DeployPhylaxSafeDeployer script = new DeployPhylaxSafeDeployer();
        assertEq(script.SAFE_PROXY_FACTORY().codehash, script.SAFE_PROXY_FACTORY_CODE_HASH());
        assertEq(script.SAFE_L2_SINGLETON().codehash, script.SAFE_L2_SINGLETON_CODE_HASH());
        assertEq(script.SAFE_FALLBACK_HANDLER().codehash, script.SAFE_FALLBACK_HANDLER_CODE_HASH());
        // The unit-test fixtures are the same bytecode.
        assertEq(CanonicalSafe141.PROXY_FACTORY.codehash, CanonicalSafe141.PROXY_FACTORY_CODE_HASH);
        assertEq(CanonicalSafe141.SAFE_L2_SINGLETON.codehash, CanonicalSafe141.SAFE_L2_SINGLETON_CODE_HASH);
        assertEq(CanonicalSafe141.FALLBACK_HANDLER.codehash, CanonicalSafe141.FALLBACK_HANDLER_CODE_HASH);

        address owner = makeAddr("ownerSafe");
        vm.etch(owner, hex"00");
        address platformSender = makeAddr("platformSender");
        PhylaxSafeDeployer deployer = script.deploy("ethereum-staging", makeAddr("broadcaster"), owner, platformSender);
        assertEq(address(deployer), script.predictDeployer("ethereum-staging", owner, platformSender));

        bytes32 project = keccak256("fork project");
        (address signer, uint256 key) = makeAddrAndKey("signer");
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("PhylaxSafeDeployer"),
                keccak256("1"),
                block.chainid,
                address(deployer)
            )
        );
        bytes32 claim = keccak256(abi.encode(keccak256("SafeClaim(bytes32 projectId,address signer)"), project, signer));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, keccak256(abi.encodePacked("\x19\x01", domain, claim)));

        address predicted = deployer.predictSafe(project);
        vm.prank(platformSender);
        assertEq(deployer.deploySafe(project, signer, abi.encodePacked(r, s, v)), predicted);

        address[] memory owners = ISafeOwners(predicted).getOwners();
        assertEq(owners.length, 1);
        assertEq(owners[0], signer);
        assertEq(ISafeOwners(predicted).getThreshold(), 1);
    }
}
