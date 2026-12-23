// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";

import {ISafe, ISafeProxyFactory, PhylaxSafeDeployer} from "../src/PhylaxSafeDeployer.sol";
import {CanonicalSafe141} from "./utils/CanonicalSafe141.sol";
import {ISafeProxyFactoryCreationCode, PhylaxSafeDeployerTestBase} from "./utils/PhylaxSafeDeployerTestBase.sol";

contract PhylaxSafeDeployerTest is PhylaxSafeDeployerTestBase {
    // keccak256("fallback_manager.handler.address"), from Safe's FallbackManager.
    bytes32 internal constant FALLBACK_HANDLER_STORAGE_SLOT =
        0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;
    bytes32 internal constant PROJECT = keccak256("project");
    address internal constant SENTINEL_OWNERS = address(1);
    /// @dev keccak256 of the pinned build's creation code. It moves the CREATE2 address of every
    ///      deployer, so a change here needs a deliberate update, never a path or machine difference.
    bytes32 internal constant CREATION_CODE_HASH = 0xbea371b795bc4e492a1734b193b723eecbdbd6d60de3b24c7d42989055830151;

    address internal owner = makeAddr("owner");
    address internal platformSender = makeAddr("platformSender");
    address internal signer;
    uint256 internal signerKey;

    PhylaxSafeDeployer internal deployer;

    event SafeMultiSigTransaction(
        address to,
        uint256 value,
        bytes data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        bytes signatures,
        bytes additionalInfo
    );

    function setUp() public {
        (signer, signerKey) = makeAddrAndKey("signer");
        CanonicalSafe141.etch();

        deployer = new PhylaxSafeDeployer(owner);
        vm.prank(owner);
        deployer.setSender(platformSender);
    }

    function test_CreationCodeIsPinned() public pure {
        assertEq(keccak256(type(PhylaxSafeDeployer).creationCode), CREATION_CODE_HASH);
    }

    function test_ProxyInitCodeHashMatchesCanonicalFactory() public view {
        _assertCanonicalProxyInitCodeHash();
    }

    function test_StartsWithHandOversPaused() public {
        PhylaxSafeDeployer fresh = new PhylaxSafeDeployer(owner);

        assertEq(fresh.owner(), owner);
        assertEq(fresh.sender(), address(0));
        vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.UnauthorizedSender.selector, platformSender));
        vm.prank(platformSender);
        fresh.deploySafe(PROJECT, signer, _signClaim(signerKey, address(fresh), PROJECT, signer));
    }

    function test_DeploysSafeAtPredictedAddressOwnedOnlyBySigner() public {
        vm.expectCall(
            address(deployer.SAFE_PROXY_FACTORY()),
            abi.encodeCall(ISafeProxyFactoryCreationCode.proxyCreationCode, ()),
            0
        );
        address predicted = deployer.predictSafe(PROJECT);
        assertEq(predicted.code.length, 0);

        vm.expectEmit(predicted);
        emit SafeMultiSigTransaction(
            predicted,
            0,
            abi.encodeCall(ISafe.swapOwner, (SENTINEL_OWNERS, address(deployer), signer)),
            0,
            0,
            0,
            0,
            address(0),
            address(0),
            abi.encodePacked(uint256(uint160(address(deployer))), bytes32(0), uint8(1)),
            abi.encode(uint256(0), address(deployer), uint256(1))
        );
        vm.expectEmit(address(deployer));
        emit PhylaxSafeDeployer.SafeHandedOver(PROJECT, predicted, signer);
        address safe = _deploySafe(PROJECT, signer, _sign(signerKey, PROJECT, signer));

        assertEq(safe, predicted);
        assertTrue(deployer.isHandedOver(PROJECT));
        _assertSoleOwner(safe, signer);
        assertEq(
            address(uint160(uint256(vm.load(safe, FALLBACK_HANDLER_STORAGE_SLOT)))), deployer.SAFE_FALLBACK_HANDLER()
        );
    }

    function testFuzz_HandsOverAnyProjectToAnySigner(bytes32 projectId, uint256 key) public {
        key = bound(key, 1, SECP256K1_ORDER - 1);
        address claimSigner = vm.addr(key);
        address predicted = deployer.predictSafe(projectId);

        address safe = _deploySafe(projectId, claimSigner, _sign(key, projectId, claimSigner));

        assertEq(safe, predicted);
        _assertSoleOwner(safe, claimSigner);
    }

    function test_HandsOverSafeCreatedByAnotherAccount() public {
        address[] memory owners = new address[](1);
        owners[0] = address(deployer);
        bytes memory initializer = abi.encodeCall(
            ISafe.setup,
            (owners, 1, address(0), "", deployer.SAFE_FALLBACK_HANDLER(), address(0), 0, payable(address(0)))
        );

        vm.prank(makeAddr("anyone"));
        address created = address(
            deployer.SAFE_PROXY_FACTORY()
                .createProxyWithNonce(deployer.SAFE_L2_SINGLETON(), initializer, uint256(PROJECT))
        );
        assertEq(created, deployer.predictSafe(PROJECT));

        // The hand-over reuses the existing Safe instead of creating it again.
        vm.expectCall(
            address(deployer.SAFE_PROXY_FACTORY()),
            abi.encodeWithSelector(ISafeProxyFactory.createProxyWithNonce.selector),
            0
        );
        address safe = _deploySafe(PROJECT, signer, _sign(signerKey, PROJECT, signer));

        assertEq(safe, created);
        _assertSoleOwner(safe, signer);
    }

    function test_RevertWhen_HandOverIsReplayed() public {
        bytes memory signature = _sign(signerKey, PROJECT, signer);
        address safe = _deploySafe(PROJECT, signer, signature);

        // The same claim, and a valid claim by another signer, are both rejected.
        vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.SafeAlreadyHandedOver.selector, PROJECT));
        _deploySafe(PROJECT, signer, signature);
        (address otherSigner, uint256 otherKey) = makeAddrAndKey("otherSigner");
        vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.SafeAlreadyHandedOver.selector, PROJECT));
        _deploySafe(PROJECT, otherSigner, _sign(otherKey, PROJECT, otherSigner));

        _assertSoleOwner(safe, signer);
    }

    function test_RevertWhen_ReplayedAfterDeployerIsOwnerAgain() public {
        bytes memory signature = _sign(signerKey, PROJECT, signer);
        address safe = _deploySafe(PROJECT, signer, signature);

        // The customer makes the deployer the Safe's only owner again, so Safe alone would accept the claim.
        vm.prank(safe);
        ISafe(safe).swapOwner(SENTINEL_OWNERS, signer, address(deployer));
        _assertSoleOwner(safe, address(deployer));

        vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.SafeAlreadyHandedOver.selector, PROJECT));
        _deploySafe(PROJECT, signer, signature);
        _assertSoleOwner(safe, address(deployer));
    }

    function testFuzz_RevertWhen_CallerIsNotSender(address caller) public {
        vm.assume(caller != platformSender);
        bytes memory signature = _sign(signerKey, PROJECT, signer);

        vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.UnauthorizedSender.selector, caller));
        vm.prank(caller);
        deployer.deploySafe(PROJECT, signer, signature);
    }

    function test_RevertWhen_ClaimIsForAnotherProject() public {
        _expectInvalidClaim(PROJECT, signer, _sign(signerKey, keccak256("other project"), signer));
    }

    function test_RevertWhen_ClaimIsForAnotherChain() public {
        bytes memory signature = _sign(signerKey, PROJECT, signer);
        vm.chainId(block.chainid + 1);
        _expectInvalidClaim(PROJECT, signer, signature);
    }

    function test_RevertWhen_ClaimIsForAnotherContract() public {
        _expectInvalidClaim(PROJECT, signer, _signClaim(signerKey, makeAddr("otherDeployer"), PROJECT, signer));
    }

    function testFuzz_RevertWhen_ClaimIsSignedByAnotherKey(bytes32 projectId, uint256 key) public {
        key = bound(key, 1, SECP256K1_ORDER - 1);
        vm.assume(key != signerKey);
        _expectInvalidClaim(projectId, signer, _sign(key, projectId, signer));
    }

    function test_RevertWhen_ClaimNamesAnotherSigner() public {
        _expectInvalidClaim(PROJECT, signer, _sign(signerKey, PROJECT, makeAddr("attacker")));
    }

    function test_AcceptsSignatureWithZeroOrOneV() public {
        bool[2] memory seen;
        for (uint256 i; !(seen[0] && seen[1]); ++i) {
            bytes32 projectId = keccak256(abi.encode("project", i));
            bytes memory signature = _sign(signerKey, projectId, signer);
            uint8 v = uint8(signature[64]) - 27;
            if (seen[v]) continue;
            seen[v] = true;
            signature[64] = bytes1(v);

            address safe = _deploySafe(projectId, signer, signature);
            assertEq(safe, deployer.predictSafe(projectId));
            _assertSoleOwner(safe, signer);
        }
    }

    function test_AcceptsCompactSignature() public {
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(signerKey, _claimDigest(address(deployer), block.chainid, PROJECT, signer));
        bytes32 vs = bytes32((uint256(v - 27) << 255) | uint256(s));

        _assertSoleOwner(_deploySafe(PROJECT, signer, abi.encodePacked(r, vs)), signer);
    }

    function test_RevertWhen_SignatureIsMalformed() public {
        bytes memory signature = _sign(signerKey, PROJECT, signer);
        // Only v of 0 or 1 is normalized; any other v outside 27/28 is rejected.
        uint8[2] memory badV = [2, 29];
        for (uint256 i; i < badV.length; ++i) {
            signature[64] = bytes1(badV[i]);
            vm.expectRevert(ECDSA.InvalidSignature.selector);
            _deploySafe(PROJECT, signer, signature);
        }
    }

    function test_OwnerReplacesSenderWithoutMovingAnyAddress() public {
        address predicted = deployer.predictSafe(PROJECT);
        address newSender = makeAddr("newSender");
        bytes memory signature = _sign(signerKey, PROJECT, signer);

        vm.expectEmit(address(deployer));
        emit PhylaxSafeDeployer.SenderUpdated(platformSender, newSender);
        vm.prank(owner);
        deployer.setSender(newSender);

        assertEq(deployer.sender(), newSender);
        assertEq(deployer.predictSafe(PROJECT), predicted);

        vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.UnauthorizedSender.selector, platformSender));
        vm.prank(platformSender);
        deployer.deploySafe(PROJECT, signer, signature);

        vm.prank(newSender);
        address safe = deployer.deploySafe(PROJECT, signer, signature);
        assertEq(safe, predicted);
        _assertSoleOwner(safe, signer);
    }

    function testFuzz_SenderRotationKeepsEveryPrediction(bytes32 projectId, address newSender) public {
        address predicted = deployer.predictSafe(projectId);

        vm.prank(owner);
        deployer.setSender(newSender);

        assertEq(deployer.sender(), newSender);
        assertEq(deployer.predictSafe(projectId), predicted);
    }

    function testFuzz_ZeroSenderRejectsEveryCaller(address caller) public {
        vm.assume(caller != address(0));
        vm.prank(owner);
        deployer.setSender(address(0));

        bytes memory signature = _sign(signerKey, PROJECT, signer);
        address[2] memory callers = [caller, platformSender];
        for (uint256 i; i < callers.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.UnauthorizedSender.selector, callers[i]));
            vm.prank(callers[i]);
            deployer.deploySafe(PROJECT, signer, signature);
        }
    }

    function testFuzz_RevertWhen_NonOwnerReplacesSender(address caller) public {
        vm.assume(caller != owner);

        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, caller));
        vm.prank(caller);
        deployer.setSender(caller);
    }

    function testFuzz_RevertWhen_RenouncingOwnership(address caller) public {
        address[2] memory callers = [caller, owner];
        for (uint256 i; i < callers.length; ++i) {
            vm.expectRevert(PhylaxSafeDeployer.RenounceOwnershipDisabled.selector);
            vm.prank(callers[i]);
            deployer.renounceOwnership();
            assertEq(deployer.owner(), owner);
        }
    }

    function test_OwnershipTransferTakesEffectOnAcceptance() public {
        address newOwner = makeAddr("newOwner");
        address predicted = deployer.predictSafe(PROJECT);

        vm.expectEmit(address(deployer));
        emit Ownable2Step.OwnershipTransferStarted(owner, newOwner);
        vm.prank(owner);
        deployer.transferOwnership(newOwner);
        assertEq(deployer.pendingOwner(), newOwner);

        // A pending owner has no authority; the current owner keeps it and can cancel.
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, newOwner));
        vm.prank(newOwner);
        deployer.setSender(newOwner);
        vm.prank(owner);
        deployer.transferOwnership(address(0));
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, newOwner));
        vm.prank(newOwner);
        deployer.acceptOwnership();

        vm.prank(owner);
        deployer.transferOwnership(newOwner);
        vm.expectEmit(address(deployer));
        emit Ownable.OwnershipTransferred(owner, newOwner);
        vm.prank(newOwner);
        deployer.acceptOwnership();

        assertEq(deployer.owner(), newOwner);
        assertEq(deployer.pendingOwner(), address(0));
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, owner));
        vm.prank(owner);
        deployer.setSender(owner);
        vm.prank(newOwner);
        deployer.setSender(address(0));
        assertEq(deployer.sender(), address(0));
        assertEq(deployer.predictSafe(PROJECT), predicted);
    }

    function test_PredictionDependsOnProjectNotChain() public {
        address predicted = deployer.predictSafe(PROJECT);
        assertNotEq(deployer.predictSafe(keccak256("other project")), predicted);

        vm.chainId(block.chainid + 1);
        assertEq(deployer.predictSafe(PROJECT), predicted);
    }

    function _deploySafe(bytes32 projectId, address claimSigner, bytes memory signature) internal returns (address) {
        vm.prank(platformSender);
        return deployer.deploySafe(projectId, claimSigner, signature);
    }

    function _expectInvalidClaim(bytes32 projectId, address claimSigner, bytes memory signature) internal {
        vm.expectRevert(PhylaxSafeDeployer.InvalidClaimSignature.selector);
        _deploySafe(projectId, claimSigner, signature);
    }

    function _sign(uint256 key, bytes32 projectId, address claimSigner) internal view returns (bytes memory) {
        return _signClaim(key, address(deployer), projectId, claimSigner);
    }
}
