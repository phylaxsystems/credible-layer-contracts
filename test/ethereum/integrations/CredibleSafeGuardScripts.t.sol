// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {Test} from "forge-std/Test.sol";

import {CredibleSafeGuard} from "../../../src/ethereum/integrations/CredibleSafeGuard.sol";
import {DeployCredibleSafeGuard} from "../../../script/ethereum/DeployCredibleSafeGuard.s.sol";
import {GenerateSafeGuardBatch} from "../../../script/ethereum/GenerateSafeGuardBatch.s.sol";
import {SafeGuardBatch} from "../../../script/ethereum/SafeGuardBatch.sol";
import {Safe} from "../../../lib/safe-smart-account/contracts/Safe.sol";
import {SafeProxyFactory} from "../../../lib/safe-smart-account/contracts/proxies/SafeProxyFactory.sol";

contract ScriptRegistryMock {
    bool internal _credible;
    uint256 internal _lastCredibleBlock;

    function setCredible(bool credible_) external {
        _credible = credible_;
    }

    function setLastCredibleBlock(uint256 blockNumber) external {
        _lastCredibleBlock = blockNumber;
    }

    function isCredibleBlock() external view returns (bool) {
        return _credible;
    }

    function lastCredibleBlock() external view returns (uint256) {
        return _lastCredibleBlock;
    }
}

/// @dev Has code but is not a registry, exercising the deployment validation boundary.
contract UnsupportedRegistry {}

contract CredibleSafeGuardScriptsTest is Test {
    uint256 internal constant THRESHOLD = 75;
    uint256 internal constant CREATED_AT = 1_700_000_000_000;
    address internal constant PROTOCOL_MANAGER = address(0xA11CE);

    ScriptRegistryMock internal registry;
    Safe internal safe;
    DeployCredibleSafeGuard internal deployer;
    GenerateSafeGuardBatch internal generator;

    function setUp() public {
        registry = new ScriptRegistryMock();
        address[] memory owners = new address[](1);
        owners[0] = address(this);
        Safe singleton = new Safe();
        SafeProxyFactory factory = new SafeProxyFactory();
        bytes memory initializer =
            abi.encodeCall(Safe.setup, (owners, 1, address(0), "", address(0), address(0), 0, payable(address(0))));
        safe = Safe(payable(address(factory.createProxyWithNonce(address(singleton), initializer, 0))));
        deployer = new DeployCredibleSafeGuard();
        generator = new GenerateSafeGuardBatch();
    }

    function testDeployHelperPreservesGuardConstructorValidation() public {
        vm.expectRevert(CredibleSafeGuard.ZeroCredibleRegistryAddress.selector);
        deployer.deploy(address(0), THRESHOLD, PROTOCOL_MANAGER);

        vm.expectRevert(CredibleSafeGuard.ZeroFailOpenBlockThreshold.selector);
        deployer.deploy(address(registry), 0, PROTOCOL_MANAGER);

        vm.expectRevert(CredibleSafeGuard.ZeroInitialProtocolManager.selector);
        deployer.deploy(address(registry), THRESHOLD, address(0));
    }

    function testRunDeploysEnvironmentConfiguration() public {
        vm.setEnv("CREDIBLE_REGISTRY", vm.toString(address(registry)));
        vm.setEnv("FAIL_OPEN_BLOCK_THRESHOLD", vm.toString(THRESHOLD));
        vm.setEnv("INITIAL_PROTOCOL_MANAGER", vm.toString(PROTOCOL_MANAGER));
        CredibleSafeGuard configured = deployer.run();
        assertEq(address(configured.credibleRegistry()), address(registry));
        assertEq(configured.failOpenBlockThreshold(), THRESHOLD);
        assertEq(configured.initialProtocolManager(), PROTOCOL_MANAGER);
    }

    function testValidateRegistryAcceptsBoundedResponsiveRegistry() public view {
        deployer.validateRegistry(address(registry));
    }

    function testValidateRegistryRejectsCodelessAndUnsupportedAddresses() public {
        vm.expectRevert(abi.encodeWithSelector(DeployCredibleSafeGuard.RegistryHasNoCode.selector, address(0xBEEF)));
        deployer.validateRegistry(address(0xBEEF));

        UnsupportedRegistry unsupported = new UnsupportedRegistry();
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployCredibleSafeGuard.RegistryReadFailed.selector, address(unsupported), "isCredibleBlock"
            )
        );
        deployer.validateRegistry(address(unsupported));
    }

    function testInstallAndRemovalBatchesHaveSafeSelfCallShape() public {
        CredibleSafeGuard guard = deployer.deploy(address(registry), THRESHOLD, PROTOCOL_MANAGER);
        string memory install = generator.buildInstallBatch(address(safe), address(guard), block.chainid, CREATED_AT);
        string memory removal = generator.buildRemoveBatch(address(safe), block.chainid, CREATED_AT);

        assertEq(vm.parseJsonAddress(install, ".transactions[0].to"), address(safe));
        assertEq(vm.parseJsonString(install, ".transactions[0].value"), "0");
        assertEq(vm.parseJsonString(install, ".transactions[0].contractMethod.name"), "setGuard");
        assertEq(vm.parseJsonAddress(install, ".transactions[0].contractInputsValues.guard"), address(guard));
        assertEq(vm.parseJsonAddress(removal, ".transactions[0].contractInputsValues.guard"), address(0));
        assertTrue(vm.keyExistsJson(install, ".meta.checksum"));
    }

    function testRunWritesOnlyAnImportFile() public {
        CredibleSafeGuard guard = deployer.deploy(address(registry), THRESHOLD, PROTOCOL_MANAGER);
        vm.setEnv("SAFE_ADDRESS", vm.toString(address(safe)));
        vm.setEnv("SAFE_GUARD_ACTION", "install");
        vm.setEnv("CREDIBLE_SAFE_GUARD", vm.toString(address(guard)));
        vm.setEnv("SAFE_OWNER_ONLY_PROVENANCE_CONFIRMED", "false");
        vm.expectRevert(GenerateSafeGuardBatch.OwnerOnlyProvenanceNotConfirmed.selector);
        generator.run();
        vm.setEnv("SAFE_OWNER_ONLY_PROVENANCE_CONFIRMED", "true");

        (string memory json, string memory path) = generator.run();

        assertEq(path, "safe-guard-output/install.json");
        assertEq(vm.readFile(path), json);
        assertEq(vm.parseJsonAddress(json, ".transactions[0].to"), address(safe));
        vm.removeFile(path);

        vm.setEnv("SAFE_OWNER_ONLY_PROVENANCE_CONFIRMED", "false");
        vm.setEnv("SAFE_GUARD_ACTION", "remove");
        (json, path) = generator.run();
        assertEq(path, "safe-guard-output/remove.json");
        assertEq(vm.parseJsonAddress(json, ".transactions[0].contractInputsValues.guard"), address(0));
        vm.removeFile(path);
    }

    function testInstallRejectsModulesButRemovalRemainsAvailable() public {
        CredibleSafeGuard guard = deployer.deploy(address(registry), THRESHOLD, PROTOCOL_MANAGER);
        vm.prank(address(safe));
        safe.enableModule(address(0xBEEF));
        vm.expectRevert(SafeGuardBatch.SafeHasModules.selector);
        generator.buildInstallBatch(address(safe), address(guard), block.chainid, CREATED_AT);
        string memory removal = generator.buildRemoveBatch(address(safe), block.chainid, CREATED_AT);
        assertEq(vm.parseJsonAddress(removal, ".transactions[0].contractInputsValues.guard"), address(0));
    }

    function testInstallRejectsSelfFallbackHandler() public {
        CredibleSafeGuard guard = deployer.deploy(address(registry), THRESHOLD, PROTOCOL_MANAGER);
        vm.mockCall(
            address(safe),
            abi.encodeWithSignature(
                "getStorageAt(uint256,uint256)",
                uint256(0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5),
                1
            ),
            abi.encode(abi.encode(address(safe)))
        );
        vm.expectRevert(SafeGuardBatch.SafeHasSelfFallbackHandler.selector);
        generator.buildInstallBatch(address(safe), address(guard), block.chainid, CREATED_AT);
    }

    function testBatchRejectsBadInputs() public {
        CredibleSafeGuard guard = deployer.deploy(address(registry), THRESHOLD, PROTOCOL_MANAGER);

        vm.expectRevert(SafeGuardBatch.ZeroSafeAddress.selector);
        generator.buildInstallBatch(address(0), address(guard), block.chainid, CREATED_AT);

        vm.expectRevert(SafeGuardBatch.ZeroGuardAddress.selector);
        generator.buildInstallBatch(address(safe), address(0), block.chainid, CREATED_AT);

        vm.expectRevert(abi.encodeWithSelector(SafeGuardBatch.InvalidAction.selector, "replace"));
        generator.parseAction("replace");
    }
}
