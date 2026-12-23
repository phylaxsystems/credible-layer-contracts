// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {EIP712} from "solady/utils/EIP712.sol";

// Canonical Safe 1.4.1 deployments and their safe-deployments v1.4.1 `canonical` code hashes.
address constant SAFE_141_PROXY_FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
/// @dev The SafeL2 singleton, not the L1 `Safe` (0x41675C099F32341bf84BFc5382aF534df5C7461a).
address constant SAFE_141_L2_SINGLETON = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
address constant SAFE_141_FALLBACK_HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;
bytes32 constant SAFE_141_PROXY_FACTORY_CODE_HASH = 0x50c3cdc4074750a7a974204a716c999edd37482f907608d960b2b025ee0b3317;
bytes32 constant SAFE_141_L2_SINGLETON_CODE_HASH = 0xb1f926978a0f44a2c0ec8fe822418ae969bd8c3f18d61e5103100339894f81ff;
bytes32 constant SAFE_141_FALLBACK_HANDLER_CODE_HASH =
    0x7c6007a5d711cea8dfd5d91f5940ec29c7f200fe511eb1fc1397b367af3c42f9;
/// @dev Hash of the canonical factory's proxy creation code followed by abi.encode(SAFE_141_L2_SINGLETON).
bytes32 constant SAFE_141_PROXY_INIT_CODE_HASH = 0xe298282cefe913ab5d282047161268a8222e4bd4ed106300c547894bbefd31ee;

interface ISafeProxyFactory {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce)
        external
        returns (address proxy);
    function proxyCreationCode() external pure returns (bytes memory);
}

interface ISafe {
    function setup(
        address[] calldata owners,
        uint256 threshold,
        address to,
        bytes calldata data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address payable paymentReceiver
    ) external;
    function swapOwner(address prevOwner, address oldOwner, address newOwner) external;
    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool);
}

/// @title PhylaxSafeDeployer
/// @notice Deploys a project's Safe 1.4.1 at an address known in advance and hands it to the
///         customer's signer in the same transaction.
/// @dev A project's Safe address depends only on this contract's address, the canonical Safe 1.4.1
///      deployments and the project id. Neither `sender` nor the owner is an input, so rotating them
///      keeps every predicted address. Hand-overs start paused: the owner sets `sender` after
///      deployment, so the deployer's own address never commits to a sending key. `sender` is the trust root: it chooses the owner of every Safe
///      not yet handed over. A claim proves only that the signer holds its key, not that it belongs to
///      the project. Safe addresses match across chains that use the same deployer address. Claims
///      are chain-scoped, so a Safe can get a different owner on each chain. Treat it as the customer's only after a
///      `SafeHandedOver(projectId, safe, signer)` log from the configured deployer on that chain.
contract PhylaxSafeDeployer is Ownable2Step, EIP712 {
    /// @notice Canonical Safe 1.4.1 deployments.
    ISafeProxyFactory public constant SAFE_PROXY_FACTORY = ISafeProxyFactory(SAFE_141_PROXY_FACTORY);
    /// @notice Canonical SafeL2 1.4.1 singleton (not the L1 `Safe`), used on Ethereum L1 too.
    address public constant SAFE_L2_SINGLETON = SAFE_141_L2_SINGLETON;
    address public constant SAFE_FALLBACK_HANDLER = SAFE_141_FALLBACK_HANDLER;

    bytes32 private constant SAFE_CLAIM_TYPEHASH = keccak256("SafeClaim(bytes32 projectId,address signer)");

    address internal constant SENTINEL_OWNERS = address(0x1);

    /// @notice The only account allowed to deploy and hand over Safes, and so the trust root that picks
    ///         the owner of every Safe not yet handed over. `address(0)` disables hand-overs.
    address public sender;

    /// @notice Whether a project's Safe was handed over. Each project is handed over at most once.
    mapping(bytes32 projectId => bool) public isHandedOver;

    event SenderUpdated(address indexed previousSender, address indexed newSender);
    event SafeHandedOver(bytes32 indexed projectId, address indexed safe, address indexed signer);

    error UnauthorizedSender(address caller);
    error InvalidClaimSignature();
    error RenounceOwnershipDisabled();
    error SafeAlreadyHandedOver(bytes32 projectId);

    /// @dev Hand-overs start paused (`sender` is `address(0)`) until the owner calls `setSender`.
    constructor(address initialOwner) Ownable(initialOwner) {}

    /// @notice Replaces the hand-over sender. A zero sender pauses hand-overs.
    // forge-lint: disable-next-line(missing-zero-check)
    function setSender(address newSender) external onlyOwner {
        emit SenderUpdated(sender, newSender);
        sender = newSender;
    }

    /// @notice Always reverts: without an owner, `sender` could never be rotated or paused again.
    function renounceOwnership() public pure override {
        revert RenounceOwnershipDisabled();
    }

    /// @notice The Safe address for a project. It is known before the customer's signer is.
    function predictSafe(bytes32 projectId) public view returns (address) {
        return _predictSafe(projectId, keccak256(_initializer()));
    }

    /// @notice Creates the project's Safe if needed and makes `signer` its only owner.
    /// @param signature The signer's EIP-712 `SafeClaim` signature over this project, chain and contract:
    ///        65-byte `r,s,v` with v of 0, 1, 27 or 28, or 64-byte EIP-2098. ERC-1271 is not supported.
    function deploySafe(bytes32 projectId, address signer, bytes calldata signature) external returns (address safe) {
        if (msg.sender != sender) revert UnauthorizedSender(msg.sender);

        bytes32 digest = _hashTypedData(keccak256(abi.encode(SAFE_CLAIM_TYPEHASH, projectId, signer)));
        if (_recover(digest, signature) != signer) revert InvalidClaimSignature();
        // Safe ownership alone does not stop replay: the customer may make this contract an owner again.
        if (isHandedOver[projectId]) revert SafeAlreadyHandedOver(projectId);
        isHandedOver[projectId] = true;

        // Anyone may create this Safe through the factory; it is still owned by this contract.
        bytes memory initializer = _initializer();
        safe = _predictSafe(projectId, keccak256(initializer));
        if (safe.code.length == 0) {
            // forge-lint: disable-next-line(unused-return)
            SAFE_PROXY_FACTORY.createProxyWithNonce(SAFE_L2_SINGLETON, initializer, uint256(projectId));
        }

        // This contract is the Safe's only owner and the caller, so Safe accepts the pre-validated
        // signature (v = 1, r = owner). With zero safeTxGas and gasPrice, a failed swap reverts (GS013).
        // forge-lint: disable-next-item(unused-return)
        ISafe(safe)
            .execTransaction(
                safe,
                0,
                abi.encodeCall(ISafe.swapOwner, (SENTINEL_OWNERS, address(this), signer)),
                0,
                0,
                0,
                0,
                address(0),
                payable(address(0)),
                abi.encodePacked(uint256(uint160(address(this))), bytes32(0), uint8(1))
            );

        // forge-lint: disable-next-line(reentrancy-events)
        emit SafeHandedOver(projectId, safe, signer);
    }

    function _predictSafe(bytes32 projectId, bytes32 initializerHash) private pure returns (address) {
        bytes32 salt = keccak256(abi.encodePacked(initializerHash, uint256(projectId)));
        bytes32 hash =
            keccak256(abi.encodePacked(bytes1(0xff), SAFE_PROXY_FACTORY, salt, SAFE_141_PROXY_INIT_CODE_HASH));
        return address(uint160(uint256(hash)));
    }

    /// @dev Some wallets return v as 0 or 1; ecrecover needs 27 or 28.
    function _recover(bytes32 digest, bytes calldata signature) private view returns (address) {
        if (signature.length == 65 && uint8(signature[64]) < 2) {
            return ECDSA.recover(digest, uint8(signature[64]) + 27, bytes32(signature[0:32]), bytes32(signature[32:64]));
        }
        return ECDSA.recoverCalldata(digest, signature);
    }

    /// @dev A 1-of-1 Safe owned by this contract with the canonical fallback handler.
    function _initializer() private view returns (bytes memory) {
        address[] memory owners = new address[](1);
        owners[0] = address(this);
        return abi.encodeCall(
            ISafe.setup, (owners, 1, address(0), "", SAFE_FALLBACK_HANDLER, address(0), 0, payable(address(0)))
        );
    }

    function _domainNameAndVersion() internal pure override returns (string memory name, string memory version) {
        return ("PhylaxSafeDeployer", "1");
    }
}
