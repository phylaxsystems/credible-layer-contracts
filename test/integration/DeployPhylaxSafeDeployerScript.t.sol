// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployPhylaxSafeDeployer} from "../../script/DeployPhylaxSafeDeployer.s.sol";
import {CREATE_X_ADDRESS} from "../../script/ICreateX.sol";
import {ISafe, PhylaxSafeDeployer} from "../../src/PhylaxSafeDeployer.sol";
import {CreateXTestDouble} from "../utils/CreateXTestDouble.sol";

interface ISafeOwnership {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function isOwner(address account) external view returns (bool);
}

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

    function test_ScriptArtifactHandsOverSafe() public {
        _assertScriptArtifactHandOver(false);
    }

    function test_ScriptArtifactHandsOverPrecreatedSafe() public {
        _assertScriptArtifactHandOver(true);
    }

    function test_AttackerReusingBroadcasterSaltCannotClaimTheAddress() public {
        bytes32 salt = bytes32(
            abi.encodePacked(broadcaster, hex"00", bytes11(keccak256(bytes(script.SALT_PHYLAX_SAFE_DEPLOYER_NAME()))))
        );
        vm.prank(makeAddr("frontRunner"));
        address attackerDeployment = CreateXTestDouble(CREATE_X_ADDRESS)
            .deployCreate3(
                salt, abi.encodePacked(type(PhylaxSafeDeployer).creationCode, abi.encode(owner, platformSender))
            );
        assertNotEq(attackerDeployment, _expectedAddress(broadcaster));
        assertEq(address(script.deploy(broadcaster, owner, platformSender)), _expectedAddress(broadcaster));
    }

    function _assertScriptArtifactHandOver(bool precreated) internal {
        // Execute the actual script's 0.8.36 creation code, not the Safe-constrained 0.8.20 unit build.
        PhylaxSafeDeployer deployer = script.deploy(broadcaster, owner, platformSender);
        // Load Safe source artifacts without importing their <=0.8.20 compilation ceiling here.
        vm.etch(
            address(deployer.SAFE_PROXY_FACTORY()), deployCode("out/SafeProxyFactory.sol/SafeProxyFactory.json").code
        );
        vm.etch(deployer.SAFE_SINGLETON(), deployCode("out/SafeL2.sol/SafeL2.json").code);
        vm.etch(
            deployer.SAFE_FALLBACK_HANDLER(),
            deployCode("out/CompatibilityFallbackHandler.sol/CompatibilityFallbackHandler.json").code
        );
        bytes32 project = keccak256("project");
        address predicted = deployer.predictSafe(project);
        assertEq(predicted.code.length, 0);
        if (precreated) {
            address[] memory owners = new address[](1);
            owners[0] = address(deployer);
            bytes memory initializer = abi.encodeCall(
                ISafe.setup,
                (owners, 1, address(0), "", deployer.SAFE_FALLBACK_HANDLER(), address(0), 0, payable(address(0)))
            );
            vm.prank(makeAddr("anyone"));
            assertEq(
                deployer.SAFE_PROXY_FACTORY()
                    .createProxyWithNonce(deployer.SAFE_SINGLETON(), initializer, uint256(project)),
                predicted
            );
        }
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
        (uint8 v, bytes32 r, bytes32 sigS) = vm.sign(key, keccak256(abi.encodePacked("\x19\x01", domain, claim)));
        bytes memory signature = abi.encodePacked(r, sigS, v);

        vm.expectRevert(PhylaxSafeDeployer.InvalidClaimSignature.selector);
        vm.prank(platformSender);
        deployer.deploySafe(keccak256("other project"), signer, signature);

        vm.prank(platformSender);
        assertEq(deployer.deploySafe(project, signer, signature), predicted);
        address[] memory finalOwners = ISafeOwnership(predicted).getOwners();
        assertEq(finalOwners.length, 1);
        assertEq(finalOwners[0], signer);
        assertEq(ISafeOwnership(predicted).getThreshold(), 1);
        assertFalse(ISafeOwnership(predicted).isOwner(address(deployer)));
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
