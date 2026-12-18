// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployPhylaxSafeDeployer} from "../../script/DeployPhylaxSafeDeployer.s.sol";
import {CREATE_X_ADDRESS} from "../../script/ICreateX.sol";
import {ISafe, PhylaxSafeDeployer} from "../../src/PhylaxSafeDeployer.sol";
import {CanonicalSafe141} from "../utils/CanonicalSafe141.sol";
import {CreateXTestDouble} from "../utils/CreateXTestDouble.sol";

interface ISafeOwnership {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function isOwner(address account) external view returns (bool);
}

/// @dev Runs the script's pinned 0.8.36 PhylaxSafeDeployer build against canonical Safe 1.4.1 bytecode.
contract DeployPhylaxSafeDeployerScriptTest is Test {
    string internal constant ENVIRONMENT = "ethereum-staging";

    address internal broadcaster = makeAddr("phylaxDeployer");
    address internal owner = makeAddr("ownerSafe");
    address internal platformSender = makeAddr("platformSender");

    DeployPhylaxSafeDeployer internal script;

    function setUp() public {
        vm.etch(CREATE_X_ADDRESS, address(new CreateXTestDouble()).code);
        CanonicalSafe141.etchCanonicalSafe141();
        vm.etch(owner, hex"00");
        script = new DeployPhylaxSafeDeployer();
    }

    function test_DeploysAtCreate2AddressOfInitCode() public {
        PhylaxSafeDeployer deployer = script.deploy(ENVIRONMENT, broadcaster, owner, platformSender);

        assertEq(address(deployer), _expectedAddress(ENVIRONMENT, owner, platformSender));
        assertEq(address(deployer), script.predictDeployer(ENVIRONMENT, owner, platformSender));
        assertEq(deployer.owner(), owner);
        assertEq(deployer.sender(), platformSender);
        assertEq(deployer.pendingOwner(), address(0));
    }

    function test_ScriptConstantsMatchTheDeployer() public {
        PhylaxSafeDeployer deployer = script.deploy(ENVIRONMENT, broadcaster, owner, platformSender);

        assertEq(script.SAFE_PROXY_FACTORY(), address(deployer.SAFE_PROXY_FACTORY()));
        assertEq(script.SAFE_L2_SINGLETON(), deployer.SAFE_SINGLETON());
        assertEq(script.SAFE_FALLBACK_HANDLER(), deployer.SAFE_FALLBACK_HANDLER());
    }

    function test_EachEnvironmentGetsItsOwnAddress() public {
        string[4] memory environments = _environments();
        address[4] memory deployed;
        for (uint256 i; i < environments.length; ++i) {
            deployed[i] = address(script.deploy(environments[i], broadcaster, owner, platformSender));
            assertEq(deployed[i], _expectedAddress(environments[i], owner, platformSender));
            for (uint256 j; j < i; ++j) {
                assertNotEq(deployed[i], deployed[j]);
            }
        }
    }

    function testFuzz_SameEnvironmentAndInitCodeGiveSameAddressOnEveryChain(
        uint8 index,
        uint64 chainId,
        uint64 nonce,
        address otherBroadcaster
    ) public {
        vm.assume(otherBroadcaster != address(0));
        string memory environment = _environments()[index % 4];
        uint256 clean = vm.snapshotState();
        address first = address(script.deploy(environment, broadcaster, owner, platformSender));
        assertTrue(vm.revertToState(clean));

        vm.chainId(bound(chainId, 1, type(uint64).max));
        vm.setNonce(otherBroadcaster, nonce);
        assertEq(address(script.deploy(environment, otherBroadcaster, owner, platformSender)), first);
    }

    function test_AddressCommitsToOwnerAndSender() public {
        address expected = _expectedAddress(ENVIRONMENT, owner, platformSender);
        address otherOwner = makeAddr("otherOwnerSafe");
        vm.etch(otherOwner, hex"00");

        assertNotEq(address(script.deploy(ENVIRONMENT, broadcaster, otherOwner, platformSender)), expected);
        assertNotEq(address(script.deploy(ENVIRONMENT, broadcaster, owner, makeAddr("otherSender"))), expected);
    }

    function test_KeyHolderCannotOccupyAddressWithOtherArguments() public {
        address expected = _expectedAddress(ENVIRONMENT, owner, platformSender);
        bytes32 salt = _salt(ENVIRONMENT);
        address attacker = makeAddr("attacker");

        vm.prank(broadcaster);
        address attackerDeployment = CreateXTestDouble(CREATE_X_ADDRESS)
            .deployCreate2(
                salt, abi.encodePacked(type(PhylaxSafeDeployer).creationCode, abi.encode(attacker, attacker))
            );

        assertNotEq(attackerDeployment, expected);
        assertEq(address(script.deploy(ENVIRONMENT, broadcaster, owner, platformSender)), expected);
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

    function test_RevertWhen_OwnerIsSender() public {
        vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.OwnerIsSender.selector, owner));
        script.deploy(ENVIRONMENT, broadcaster, owner, owner);
    }

    function test_RevertWhen_OwnerIsNotContract() public {
        address eoa = makeAddr("eoaOwner");
        vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.OwnerIsNotContract.selector, eoa));
        script.deploy(ENVIRONMENT, broadcaster, eoa, platformSender);
    }

    function test_RevertWhen_SafeCodeIsNotCanonical() public {
        address[3] memory accounts =
            [CanonicalSafe141.PROXY_FACTORY, CanonicalSafe141.SAFE_L2_SINGLETON, CanonicalSafe141.FALLBACK_HANDLER];
        for (uint256 i; i < accounts.length; ++i) {
            uint256 clean = vm.snapshotState();
            vm.etch(accounts[i], hex"00");
            vm.expectRevert(
                abi.encodeWithSelector(
                    DeployPhylaxSafeDeployer.UnexpectedCode.selector, accounts[i], keccak256(hex"00")
                )
            );
            script.deploy(ENVIRONMENT, broadcaster, owner, platformSender);
            assertTrue(vm.revertToState(clean));
        }
    }

    function test_RevertWhen_SafeIsMissing() public {
        vm.etch(CanonicalSafe141.SAFE_L2_SINGLETON, "");
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployPhylaxSafeDeployer.UnexpectedCode.selector, CanonicalSafe141.SAFE_L2_SINGLETON, bytes32(0)
            )
        );
        script.deploy(ENVIRONMENT, broadcaster, owner, platformSender);
    }

    function test_RevertWhen_DeployerAlreadyDeployed() public {
        address deployed = address(script.deploy(ENVIRONMENT, broadcaster, owner, platformSender));

        vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.DeployerAlreadyDeployed.selector, deployed));
        script.deploy(ENVIRONMENT, makeAddr("anyone"), owner, platformSender);
    }

    function test_RunReadsConfigurationFromEnv() public {
        vm.setEnv("PHYLAX_SAFE_DEPLOYER_ENVIRONMENT", "linea-production");
        vm.setEnv("PHYLAX_SAFE_DEPLOYER_OWNER", vm.toString(owner));
        vm.setEnv("PHYLAX_SAFE_DEPLOYER_SENDER", vm.toString(platformSender));
        PhylaxSafeDeployer deployer = script.run();
        assertEq(address(deployer), _expectedAddress("linea-production", owner, platformSender));
        assertEq(deployer.owner(), owner);
        assertEq(deployer.sender(), platformSender);

        vm.setEnv("PHYLAX_SAFE_DEPLOYER_ENVIRONMENT", "linea-mainnet");
        vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.UnknownEnvironment.selector, "linea-mainnet"));
        script.run();
    }

    function test_ScriptArtifactHandsOverSafe() public {
        _assertScriptArtifactHandOver(false);
    }

    function test_ScriptArtifactHandsOverPrecreatedSafe() public {
        _assertScriptArtifactHandOver(true);
    }

    function _assertScriptArtifactHandOver(bool precreated) internal {
        PhylaxSafeDeployer deployer = script.deploy(ENVIRONMENT, broadcaster, owner, platformSender);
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

    function _environments() internal pure returns (string[4] memory) {
        return ["ethereum-staging", "ethereum-production", "linea-staging", "linea-production"];
    }

    /// @dev CreateX CREATE2 with an unpermissioned salt and cross-chain redeploy protection off.
    function _expectedAddress(string memory environment, address deployerOwner, address deployerSender)
        internal
        pure
        returns (address)
    {
        bytes memory initCode =
            abi.encodePacked(type(PhylaxSafeDeployer).creationCode, abi.encode(deployerOwner, deployerSender));
        return
            vm.computeCreate2Address(keccak256(abi.encode(_salt(environment))), keccak256(initCode), CREATE_X_ADDRESS);
    }

    /// @dev Independent of the script: 20 zero bytes || 0x00 || bytes11(keccak256(name + "-" + environment)).
    function _salt(string memory environment) internal pure returns (bytes32) {
        string memory name = string.concat("credible-layer-phylax-safe-deployer-", environment);
        return bytes32(abi.encodePacked(bytes20(0), hex"00", bytes11(keccak256(bytes(name)))));
    }
}
