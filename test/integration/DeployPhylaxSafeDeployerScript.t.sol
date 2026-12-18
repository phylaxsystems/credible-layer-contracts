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
    string internal constant ENVIRONMENT = "ethereum-staging";

    DeployPhylaxSafeDeployer internal script;

    function setUp() public {
        vm.etch(CREATE_X_ADDRESS, address(new CreateXTestDouble()).code);
        script = new DeployPhylaxSafeDeployer();
    }

    function test_DeploysAtPermissionedCreate3Address() public {
        PhylaxSafeDeployer deployer = script.deploy(ENVIRONMENT, broadcaster, owner, platformSender);

        assertEq(address(deployer), _expectedAddress(ENVIRONMENT, broadcaster));
        assertEq(deployer.owner(), owner);
        assertEq(deployer.sender(), platformSender);
    }

    function test_AddressIgnoresChainNonceAndConstructorArguments() public {
        uint256 clean = vm.snapshotState();
        address first = address(script.deploy(ENVIRONMENT, broadcaster, owner, platformSender));
        assertTrue(vm.revertToState(clean));

        vm.chainId(block.chainid + 1);
        vm.setNonce(broadcaster, 42);

        assertEq(
            address(script.deploy(ENVIRONMENT, broadcaster, makeAddr("otherOwner"), makeAddr("otherSender"))), first
        );
    }

    function test_OtherBroadcasterCannotClaimTheAddress() public {
        assertNotEq(
            address(script.deploy(ENVIRONMENT, makeAddr("frontRunner"), owner, platformSender)),
            _expectedAddress(ENVIRONMENT, broadcaster)
        );
    }

    function test_ScriptArtifactHandsOverSafe() public {
        _assertScriptArtifactHandOver(false);
    }

    function test_ScriptArtifactHandsOverPrecreatedSafe() public {
        _assertScriptArtifactHandOver(true);
    }

    function test_AttackerReusingBroadcasterSaltCannotClaimTheAddress() public {
        bytes32 salt = _salt(ENVIRONMENT, broadcaster);
        vm.prank(makeAddr("frontRunner"));
        address attackerDeployment = CreateXTestDouble(CREATE_X_ADDRESS)
            .deployCreate3(
                salt, abi.encodePacked(type(PhylaxSafeDeployer).creationCode, abi.encode(owner, platformSender))
            );
        assertNotEq(attackerDeployment, _expectedAddress(ENVIRONMENT, broadcaster));
        assertEq(
            address(script.deploy(ENVIRONMENT, broadcaster, owner, platformSender)),
            _expectedAddress(ENVIRONMENT, broadcaster)
        );
    }

    function test_EachEnvironmentGetsItsOwnAddress() public {
        string[4] memory environments = ["ethereum-staging", "ethereum-production", "linea-staging", "linea-production"];
        address[4] memory deployed;
        for (uint256 i; i < environments.length; ++i) {
            deployed[i] = address(script.deploy(environments[i], broadcaster, owner, platformSender));
            assertEq(deployed[i], _expectedAddress(environments[i], broadcaster));
            for (uint256 j; j < i; ++j) {
                assertNotEq(deployed[i], deployed[j]);
            }
        }
    }

    function testFuzz_SameEnvironmentAndBroadcasterGiveSameAddressOnEveryChain(uint8 index, uint64 chainId) public {
        string[4] memory environments = ["ethereum-staging", "ethereum-production", "linea-staging", "linea-production"];
        string memory environment = environments[index % 4];
        uint256 clean = vm.snapshotState();
        address first = address(script.deploy(environment, broadcaster, owner, platformSender));
        assertTrue(vm.revertToState(clean));

        vm.chainId(bound(chainId, 1, type(uint64).max));
        assertEq(address(script.deploy(environment, broadcaster, owner, platformSender)), first);
    }

    function testFuzz_RevertWhen_EnvironmentIsUnknown(string memory environment) public {
        bytes32 name = keccak256(bytes(environment));
        vm.assume(
            name != keccak256("ethereum-staging") && name != keccak256("ethereum-production")
                && name != keccak256("linea-staging") && name != keccak256("linea-production")
        );
        vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.UnknownEnvironment.selector, environment));
        script.deploy(environment, broadcaster, owner, platformSender);
    }

    function test_RevertWhen_EnvironmentIsNearMiss() public {
        string[5] memory names = ["", "ethereum", "Ethereum-Staging", "linea-production ", "ethereum-staging\x00"];
        for (uint256 i; i < names.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.UnknownEnvironment.selector, names[i]));
            script.deploy(names[i], broadcaster, owner, platformSender);
        }
    }

    function test_RunReadsEnvironmentFromEnv() public {
        vm.setEnv("PHYLAX_SAFE_DEPLOYER_ENVIRONMENT", "linea-production");
        vm.setEnv("PHYLAX_SAFE_DEPLOYER_OWNER", vm.toString(owner));
        vm.setEnv("PHYLAX_SAFE_DEPLOYER_SENDER", vm.toString(platformSender));
        PhylaxSafeDeployer deployer = script.run();
        assertEq(address(deployer), _expectedAddress("linea-production", address(this)));
        assertEq(deployer.owner(), owner);
        assertEq(deployer.sender(), platformSender);

        vm.setEnv("PHYLAX_SAFE_DEPLOYER_ENVIRONMENT", "linea-mainnet");
        vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.UnknownEnvironment.selector, "linea-mainnet"));
        script.run();
    }

    function _assertScriptArtifactHandOver(bool precreated) internal {
        // Execute the actual script's 0.8.36 creation code, not the Safe-constrained 0.8.20 unit build.
        PhylaxSafeDeployer deployer = script.deploy(ENVIRONMENT, broadcaster, owner, platformSender);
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
    function _expectedAddress(string memory environment, address account) internal view returns (address) {
        bytes32 salt = _salt(environment, account);
        bytes32 guardedSalt = keccak256(abi.encode(bytes32(uint256(uint160(account))), salt));
        address proxy = vm.computeCreate2Address(guardedSalt, keccak256(CREATE3_PROXY_INITCODE), CREATE_X_ADDRESS);
        return vm.computeCreateAddress(proxy, 1);
    }

    /// @dev Independent of the script: broadcaster || 0x00 || bytes11(keccak256(name + "-" + environment)).
    function _salt(string memory environment, address account) internal pure returns (bytes32) {
        string memory name = string.concat("credible-layer-phylax-safe-deployer-", environment);
        return bytes32(abi.encodePacked(account, hex"00", bytes11(keccak256(bytes(name)))));
    }
}
