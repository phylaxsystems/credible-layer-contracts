// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";

import {ISafe, ISafeProxyFactory, PhylaxSafeDeployer} from "../src/PhylaxSafeDeployer.sol";
import {CanonicalSafe141} from "./utils/CanonicalSafe141.sol";

interface ISafeOwners {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function isOwner(address account) external view returns (bool);
}

contract PhylaxSafeDeployerTest is Test {
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant CLAIM_TYPEHASH = keccak256("SafeClaim(bytes32 projectId,address signer)");
    // keccak256("fallback_manager.handler.address"), from Safe's FallbackManager.
    bytes32 internal constant FALLBACK_HANDLER_STORAGE_SLOT =
        0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;
    bytes32 internal constant PROJECT = keccak256("project");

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

    event SenderUpdated(address indexed previousSender, address indexed newSender);
    event SafeHandedOver(bytes32 indexed projectId, address indexed safe, address indexed signer);

    function setUp() public {
        (signer, signerKey) = makeAddrAndKey("signer");

        // The canonical Safe 1.4.1 factory, SafeL2 singleton and fallback handler bytecode.
        CanonicalSafe141.etchCanonicalSafe141();

        deployer = new PhylaxSafeDeployer(owner, platformSender);
    }

    function test_DeploysSafeAtPredictedAddressOwnedOnlyBySigner() public {
        address predicted = deployer.predictSafe(PROJECT);
        assertEq(predicted.code.length, 0);

        vm.expectEmit(predicted);
        emit SafeMultiSigTransaction(
            predicted,
            0,
            abi.encodeCall(ISafe.swapOwner, (address(1), address(deployer), signer)),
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
        emit SafeHandedOver(PROJECT, predicted, signer);
        address safe = _deploySafe(PROJECT, signer, _sign(signerKey, PROJECT, signer));

        assertEq(safe, predicted);
        _assertOnlyOwner(safe, signer);
        assertEq(
            address(uint160(uint256(vm.load(safe, FALLBACK_HANDLER_STORAGE_SLOT)))), deployer.SAFE_FALLBACK_HANDLER()
        );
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
            deployer.SAFE_PROXY_FACTORY().createProxyWithNonce(deployer.SAFE_SINGLETON(), initializer, uint256(PROJECT))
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
        _assertOnlyOwner(safe, signer);
    }

    function test_RevertWhen_SafeWasAlreadyHandedOver() public {
        _deploySafe(PROJECT, signer, _sign(signerKey, PROJECT, signer));
        (address otherSigner, uint256 otherKey) = makeAddrAndKey("otherSigner");
        bytes memory signature = _sign(otherKey, PROJECT, otherSigner);

        // The deployer is no longer an owner, so Safe rejects its approval.
        vm.expectRevert(bytes("GS026"));
        _deploySafe(PROJECT, otherSigner, signature);
    }

    function test_RevertWhen_HandOverIsReplayed() public {
        bytes memory signature = _sign(signerKey, PROJECT, signer);
        _deploySafe(PROJECT, signer, signature);

        vm.expectRevert(bytes("GS026"));
        _deploySafe(PROJECT, signer, signature);
        _assertOnlyOwner(deployer.predictSafe(PROJECT), signer);
    }

    function testFuzz_HandsOverAnyProjectToAnySigner(bytes32 projectId, uint256 key) public {
        key = bound(key, 1, SECP256K1_ORDER - 1);
        address claimSigner = vm.addr(key);
        address predicted = deployer.predictSafe(projectId);

        address safe = _deploySafe(projectId, claimSigner, _sign(key, projectId, claimSigner));

        assertEq(safe, predicted);
        _assertOnlyOwner(safe, claimSigner);
    }

    function testFuzz_RevertWhen_ClaimIsSignedByAnotherKey(bytes32 projectId, uint256 key) public {
        key = bound(key, 1, SECP256K1_ORDER - 1);
        vm.assume(key != signerKey);
        _expectInvalidClaim(projectId, signer, _sign(key, projectId, signer));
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
        bytes32 digest = _digest(makeAddr("otherDeployer"), block.chainid, PROJECT, signer);
        _expectInvalidClaim(PROJECT, signer, _signDigest(signerKey, digest));
    }

    function test_RevertWhen_ClaimIsSignedByAnotherAccount() public {
        (, uint256 attackerKey) = makeAddrAndKey("attacker");
        _expectInvalidClaim(PROJECT, signer, _sign(attackerKey, PROJECT, signer));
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
            _assertOnlyOwner(safe, signer);
        }
    }

    function test_AcceptsCompactSignature() public {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, _digest(address(deployer), block.chainid, PROJECT, signer));
        bytes32 vs = bytes32((uint256(v - 27) << 255) | uint256(s));

        _assertOnlyOwner(_deploySafe(PROJECT, signer, abi.encodePacked(r, vs)), signer);
    }

    function test_RevertWhen_SignatureIsMalformed() public {
        bytes memory signature = _sign(signerKey, PROJECT, signer);
        signature[64] = bytes1(uint8(29));

        vm.expectRevert(ECDSA.InvalidSignature.selector);
        _deploySafe(PROJECT, signer, signature);
    }

    function test_OwnerReplacesSenderWithoutMovingAnyAddress() public {
        address deployerAddress = address(deployer);
        address predicted = deployer.predictSafe(PROJECT);
        address newSender = makeAddr("newSender");
        bytes memory signature = _sign(signerKey, PROJECT, signer);

        vm.expectEmit(address(deployer));
        emit SenderUpdated(platformSender, newSender);
        vm.prank(owner);
        deployer.setSender(newSender);

        assertEq(deployer.sender(), newSender);
        assertEq(address(deployer), deployerAddress);
        assertEq(deployer.predictSafe(PROJECT), predicted);

        vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.UnauthorizedSender.selector, platformSender));
        vm.prank(platformSender);
        deployer.deploySafe(PROJECT, signer, signature);

        vm.prank(newSender);
        address safe = deployer.deploySafe(PROJECT, signer, signature);
        assertEq(safe, predicted);
        _assertOnlyOwner(safe, signer);
    }

    function test_ZeroSenderDisablesHandOvers() public {
        vm.prank(owner);
        deployer.setSender(address(0));

        bytes memory signature = _sign(signerKey, PROJECT, signer);
        vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.UnauthorizedSender.selector, platformSender));
        vm.prank(platformSender);
        deployer.deploySafe(PROJECT, signer, signature);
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
        vm.expectRevert(abi.encodeWithSelector(PhylaxSafeDeployer.UnauthorizedSender.selector, caller));
        vm.prank(caller);
        deployer.deploySafe(PROJECT, signer, signature);
    }

    function testFuzz_RevertWhen_AnyoneRenouncesOwnership(address caller) public {
        vm.expectRevert(PhylaxSafeDeployer.RenounceOwnershipDisabled.selector);
        vm.prank(caller);
        deployer.renounceOwnership();
    }

    function test_RevertWhen_OwnerRenouncesOwnership() public {
        vm.expectRevert(PhylaxSafeDeployer.RenounceOwnershipDisabled.selector);
        vm.prank(owner);
        deployer.renounceOwnership();
        assertEq(deployer.owner(), owner);
    }

    function testFuzz_RevertWhen_NonOwnerReplacesSender(address caller) public {
        vm.assume(caller != owner);

        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, caller));
        vm.prank(caller);
        deployer.setSender(caller);
    }

    function test_PredictedAddressDependsOnlyOnDeployerAndProject() public {
        address predicted = deployer.predictSafe(PROJECT);
        assertNotEq(deployer.predictSafe(keccak256("other project")), predicted);

        vm.chainId(block.chainid + 1);
        assertEq(deployer.predictSafe(PROJECT), predicted);

        // Another deployer with different owner and sender at the same address predicts the same Safes.
        vm.etch(address(deployer), address(new PhylaxSafeDeployer(makeAddr("otherOwner"), makeAddr("other"))).code);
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
        return _signDigest(key, _digest(address(deployer), block.chainid, projectId, claimSigner));
    }

    function _signDigest(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _digest(address verifyingContract, uint256 chainId, bytes32 projectId, address claimSigner)
        internal
        pure
        returns (bytes32)
    {
        bytes32 domainSeparator = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("PhylaxSafeDeployer"), keccak256("1"), chainId, verifyingContract)
        );
        bytes32 structHash = keccak256(abi.encode(CLAIM_TYPEHASH, projectId, claimSigner));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    function _assertOnlyOwner(address safe, address expectedOwner) internal view {
        address[] memory owners = ISafeOwners(safe).getOwners();
        assertEq(owners.length, 1);
        assertEq(owners[0], expectedOwner);
        assertEq(ISafeOwners(safe).getThreshold(), 1);
        assertFalse(ISafeOwners(safe).isOwner(address(deployer)));
    }
}
