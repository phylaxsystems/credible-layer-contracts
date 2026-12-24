// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {DeployPhylaxSafeDeployer} from "../../script/DeployPhylaxSafeDeployer.s.sol";
import {ICreateX, CREATE_X_ADDRESS} from "../../script/ICreateX.sol";
import {
    PhylaxSafeDeployer,
    SAFE_141_FALLBACK_HANDLER,
    SAFE_141_L2_SINGLETON,
    SAFE_141_PROXY_FACTORY
} from "../../src/PhylaxSafeDeployer.sol";
import {CanonicalCreateX} from "../utils/CanonicalCreateX.sol";
import {CanonicalSafe141} from "../utils/CanonicalSafe141.sol";
import {ISafeOwners, PhylaxSafeDeployerTestBase} from "../utils/PhylaxSafeDeployerTestBase.sol";

contract DeployPhylaxSafeDeployerScriptTest is PhylaxSafeDeployerTestBase {
    string internal constant ENVIRONMENT = "ethereum-staging";

    address internal broadcaster = makeAddr("phylaxDeployer");
    address internal owner;

    DeployPhylaxSafeDeployer internal script;

    function setUp() public {
        vm.etch(CREATE_X_ADDRESS, CanonicalCreateX.RUNTIME_CODE);
        CanonicalSafe141.etch();
        owner = _createOwnerSafe("governor");
        script = new DeployPhylaxSafeDeployer();
    }

    function test_DeploysPausedAtCreate2AddressOfInitCode() public {
        PhylaxSafeDeployer deployer = script.deploy(ENVIRONMENT, broadcaster, owner);

        assertEq(address(deployer), _expectedAddress(ENVIRONMENT, owner));
        assertEq(address(deployer), script.predictDeployer(ENVIRONMENT, owner));
        assertEq(deployer.owner(), owner);
        assertEq(deployer.sender(), address(0));
        assertEq(deployer.pendingOwner(), address(0));
    }

    function test_EachEnvironmentGetsItsOwnAddress() public {
        string[4] memory environments = _environments();
        address[4] memory deployed;
        for (uint256 i; i < environments.length; ++i) {
            deployed[i] = address(script.deploy(environments[i], broadcaster, owner));
            assertEq(deployed[i], _expectedAddress(environments[i], owner));
            for (uint256 j; j < i; ++j) {
                assertNotEq(deployed[i], deployed[j]);
            }
        }
    }

    function testFuzz_SameEnvironmentAndOwnerGiveSameAddressOnEveryChain(
        uint8 index,
        uint64 chainId,
        uint64 nonce,
        address otherBroadcaster
    ) public {
        vm.assume(otherBroadcaster != address(0));
        string memory environment = _environments()[index % 4];
        uint256 clean = vm.snapshotState();
        address first = address(script.deploy(environment, broadcaster, owner));
        assertTrue(vm.revertToState(clean));

        vm.chainId(bound(chainId, 1, type(uint64).max));
        vm.setNonce(otherBroadcaster, uint64(bound(nonce, vm.getNonce(otherBroadcaster), type(uint64).max - 1)));
        assertEq(address(script.deploy(environment, otherBroadcaster, owner)), first);
    }

    /// @dev Chain A rotates its sender. Chain B, deployed later at the same address, starts paused, so the
    ///      retired sender never regains power there; B's owner enables the current sender.
    function test_RetiredSenderStaysPausedOnNewChain() public {
        address retiredSender = makeAddr("retiredSender");
        address currentSender = makeAddr("currentSender");
        uint256 clean = vm.snapshotState();

        PhylaxSafeDeployer onA = script.deploy(ENVIRONMENT, broadcaster, owner);
        vm.startPrank(owner);
        onA.setSender(retiredSender);
        onA.setSender(currentSender);
        vm.stopPrank();
        address addressOnA = address(onA);
        address safeOnA = onA.predictSafe(keccak256("project"));
        assertTrue(vm.revertToState(clean));

        vm.chainId(block.chainid + 1);
        PhylaxSafeDeployer onB = script.deploy(ENVIRONMENT, makeAddr("anyone"), owner);
        assertEq(address(onB), addressOnA);
        assertEq(onB.predictSafe(keccak256("project")), safeOnA);
        assertEq(onB.sender(), address(0));

        vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.UnauthorizedSender.selector, retiredSender));
        vm.prank(retiredSender);
        onB.deploySafe(keccak256("project"), retiredSender, "");

        vm.prank(owner);
        onB.setSender(currentSender);
        assertEq(onB.sender(), currentSender);
    }

    function test_AddressCommitsToOwner() public {
        address expected = _expectedAddress(ENVIRONMENT, owner);
        address attacker = makeAddr("attacker");

        // Anyone can use the salt, but other constructor arguments give another address.
        vm.prank(broadcaster);
        address attackerDeployment = ICreateX(CREATE_X_ADDRESS)
            .deployCreate2(
                _salt(ENVIRONMENT), abi.encodePacked(type(PhylaxSafeDeployer).creationCode, abi.encode(attacker))
            );
        assertNotEq(attackerDeployment, expected);
        assertEq(attackerDeployment, script.predictDeployer(ENVIRONMENT, attacker));

        assertEq(address(script.deploy(ENVIRONMENT, broadcaster, owner)), expected);
    }

    function test_RevertWhen_EnvironmentIsUnknown() public {
        string[6] memory names =
            ["", "ethereum", "Ethereum-Staging", "linea-production ", "ethereum-staging\x00", "linea-mainnet"];
        for (uint256 i; i < names.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.UnknownEnvironment.selector, names[i]));
            script.deploy(names[i], broadcaster, owner);
        }
    }

    function test_RevertWhen_OwnerIsNotSafe() public {
        address stopOnly = makeAddr("stopOnly");
        vm.etch(stopOnly, hex"00");
        // The singleton's constructor leaves threshold 1 (slot 4) and no owners; the fixture etches runtime only.
        vm.store(SAFE_141_L2_SINGLETON, bytes32(uint256(4)), bytes32(uint256(1)));
        assertEq(ISafeOwners(SAFE_141_L2_SINGLETON).getThreshold(), 1);
        // address(2) is the SHA-256 precompile: no code, but a 32-byte answer to any call.
        address[5] memory owners =
            [makeAddr("eoaOwner"), stopOnly, SAFE_141_FALLBACK_HANDLER, SAFE_141_L2_SINGLETON, address(2)];
        for (uint256 i; i < owners.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.OwnerIsNotSafe.selector, owners[i]));
            script.deploy(ENVIRONMENT, broadcaster, owners[i]);
        }
    }

    function test_RevertWhen_OwnerAnswersWithImpossibleOwners() public {
        address fake = makeAddr("fakeSafe");
        vm.etch(fake, hex"00");
        vm.mockCall(fake, abi.encodeCall(ISafeOwners.getThreshold, ()), abi.encode(uint256(1)));
        address[] memory zeroOwner = new address[](1);
        address[] memory sentinelOwner = new address[](1);
        sentinelOwner[0] = address(1);
        bytes[5] memory replies = [
            abi.encode(zeroOwner),
            abi.encode(sentinelOwner),
            abi.encode(uint256(32), uint256(1)), // truncated: count 1, no element
            abi.encode(uint256(64), uint256(1), makeAddr("x")), // wrong offset
            abi.encode(uint256(32), uint256(1), type(uint256).max) // dirty address
        ];
        for (uint256 i; i < replies.length; ++i) {
            vm.mockCall(fake, abi.encodeCall(ISafeOwners.getOwners, ()), replies[i]);
            vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.OwnerIsNotSafe.selector, fake));
            script.deploy(ENVIRONMENT, broadcaster, fake);
        }
    }

    function test_RevertWhen_DependencyCodeIsNotCanonical() public {
        address[4] memory accounts =
            [CREATE_X_ADDRESS, SAFE_141_PROXY_FACTORY, SAFE_141_L2_SINGLETON, SAFE_141_FALLBACK_HANDLER];
        bytes[2] memory codes = [bytes(hex"00"), bytes("")];
        for (uint256 i; i < accounts.length; ++i) {
            for (uint256 j; j < codes.length; ++j) {
                uint256 clean = vm.snapshotState();
                vm.etch(accounts[i], codes[j]);
                vm.expectRevert(
                    abi.encodeWithSelector(
                        DeployPhylaxSafeDeployer.UnexpectedCode.selector, accounts[i], accounts[i].codehash
                    )
                );
                script.deploy(ENVIRONMENT, broadcaster, owner);
                assertTrue(vm.revertToState(clean));
            }
        }
    }

    function test_RevertWhen_DeployerAlreadyDeployed() public {
        address deployed = address(script.deploy(ENVIRONMENT, broadcaster, owner));

        vm.expectRevert(abi.encodeWithSelector(DeployPhylaxSafeDeployer.DeployerAlreadyDeployed.selector, deployed));
        script.deploy(ENVIRONMENT, makeAddr("anyone"), owner);
    }

    function test_RunReadsConfigurationFromEnv() public {
        vm.setEnv("PHYLAX_SAFE_DEPLOYER_ENVIRONMENT", "linea-production");
        vm.setEnv("PHYLAX_SAFE_DEPLOYER_OWNER", vm.toString(owner));

        PhylaxSafeDeployer deployer = script.run();

        assertEq(address(deployer), _expectedAddress("linea-production", owner));
        assertEq(deployer.owner(), owner);
    }

    function _environments() internal pure returns (string[4] memory) {
        return ["ethereum-staging", "ethereum-production", "linea-staging", "linea-production"];
    }

    /// @dev CreateX CREATE2 with an unpermissioned salt and cross-chain redeploy protection off.
    function _expectedAddress(string memory environment, address deployerOwner) internal pure returns (address) {
        bytes memory initCode = abi.encodePacked(type(PhylaxSafeDeployer).creationCode, abi.encode(deployerOwner));
        return
            vm.computeCreate2Address(keccak256(abi.encode(_salt(environment))), keccak256(initCode), CREATE_X_ADDRESS);
    }

    /// @dev Independent of the script: 20 zero bytes || 0x00 || bytes11(keccak256(name + "-" + environment)).
    function _salt(string memory environment) internal pure returns (bytes32) {
        string memory name = string.concat("credible-layer-phylax-safe-deployer-", environment);
        return bytes32(abi.encodePacked(bytes20(0), hex"00", bytes11(keccak256(bytes(name)))));
    }
}
