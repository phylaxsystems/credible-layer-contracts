// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployPhylaxSafeDeployer} from "../../script/DeployPhylaxSafeDeployer.s.sol";
import {CREATE_X_ADDRESS} from "../../script/ICreateX.sol";
import {PhylaxSafeDeployer} from "../../src/PhylaxSafeDeployer.sol";
import {CreateXTestDouble} from "../utils/CreateXTestDouble.sol";

contract DeployPhylaxSafeDeployerScriptTest is Test {
    bytes internal constant CREATE3_PROXY_INITCODE = hex"67363d3d37363d34f03d5260086018f3";

    address internal broadcaster = makeAddr("phylaxDeployer");
    address internal owner = makeAddr("owner");
    address internal platformSender = makeAddr("platformSender");

    DeployPhylaxSafeDeployer internal script;

    function setUp() public {
        vm.etch(CREATE_X_ADDRESS, address(new CreateXTestDouble()).code);
        script = new DeployPhylaxSafeDeployer();
    }

    function test_DeploysAtPermissionedCreate3Address() public {
        PhylaxSafeDeployer deployer = script.deploy(broadcaster, owner, platformSender);

        assertEq(address(deployer), _expectedAddress(broadcaster));
        assertEq(deployer.owner(), owner);
        assertEq(deployer.sender(), platformSender);
    }

    function test_AddressIgnoresChainNonceAndConstructorArguments() public {
        uint256 clean = vm.snapshotState();
        address first = address(script.deploy(broadcaster, owner, platformSender));
        assertTrue(vm.revertToState(clean));

        vm.chainId(block.chainid + 1);
        vm.setNonce(broadcaster, 42);

        assertEq(address(script.deploy(broadcaster, makeAddr("otherOwner"), makeAddr("otherSender"))), first);
    }

    function test_OtherBroadcasterCannotClaimTheAddress() public {
        assertNotEq(
            address(script.deploy(makeAddr("frontRunner"), owner, platformSender)), _expectedAddress(broadcaster)
        );
    }

    /// @dev CreateX CREATE3 with a permissioned salt and cross-chain redeploy protection off.
    function _expectedAddress(address account) internal view returns (address) {
        bytes32 salt = bytes32(
            abi.encodePacked(account, hex"00", bytes11(keccak256(bytes(script.SALT_PHYLAX_SAFE_DEPLOYER_NAME()))))
        );
        bytes32 guardedSalt = keccak256(abi.encode(bytes32(uint256(uint160(account))), salt));
        address proxy = vm.computeCreate2Address(guardedSalt, keccak256(CREATE3_PROXY_INITCODE), CREATE_X_ADDRESS);
        return vm.computeCreateAddress(proxy, 1);
    }
}
