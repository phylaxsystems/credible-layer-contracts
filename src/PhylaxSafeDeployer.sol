// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.20;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {EIP712} from "solady/utils/EIP712.sol";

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
///      keeps every predicted address.
contract PhylaxSafeDeployer is Ownable2Step, EIP712 {
    /// @notice Canonical Safe 1.4.1 deployments.
    ISafeProxyFactory public constant SAFE_PROXY_FACTORY =
        ISafeProxyFactory(0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67);
    /// @notice Canonical SafeL2 1.4.1 singleton, including on Ethereum L1.
    address public constant SAFE_SINGLETON = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address public constant SAFE_FALLBACK_HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;

    bytes32 public constant SAFE_CLAIM_TYPEHASH = keccak256("SafeClaim(bytes32 projectId,address signer)");

    address internal constant SENTINEL_OWNERS = address(0x1);

    /// @notice The only account allowed to deploy and hand over Safes. `address(0)` disables hand-overs.
    address public sender;

    event SenderUpdated(address indexed previousSender, address indexed newSender);
    event SafeHandedOver(bytes32 indexed projectId, address indexed safe, address indexed signer);

    error UnauthorizedSender(address caller);
    error InvalidClaimSignature();

    constructor(address initialOwner, address initialSender) Ownable(initialOwner) {
        _setSender(initialSender);
    }

    /// @notice Replaces the account allowed to hand over Safes.
    function setSender(address newSender) external onlyOwner {
        _setSender(newSender);
    }

    /// @notice The Safe address for a project. It is known before the customer's signer is.
    function predictSafe(bytes32 projectId) public view returns (address) {
        bytes32 salt = keccak256(abi.encodePacked(keccak256(_initializer()), uint256(projectId)));
        bytes32 initCodeHash =
            keccak256(abi.encodePacked(SAFE_PROXY_FACTORY.proxyCreationCode(), uint256(uint160(SAFE_SINGLETON))));
        return
            address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), SAFE_PROXY_FACTORY, salt, initCodeHash)))));
    }

    /// @notice Creates the project's Safe if needed and makes `signer` its only owner.
    /// @param signature The signer's EIP-712 `SafeClaim` signature over this project, chain and contract.
    function deploySafe(bytes32 projectId, address signer, bytes calldata signature) external returns (address safe) {
        if (msg.sender != sender) revert UnauthorizedSender(msg.sender);

        bytes32 digest = _hashTypedData(keccak256(abi.encode(SAFE_CLAIM_TYPEHASH, projectId, signer)));
        if (ECDSA.recoverCalldata(digest, signature) != signer) revert InvalidClaimSignature();

        // Anyone may create this Safe through the factory; it is still owned by this contract.
        safe = predictSafe(projectId);
        if (safe.code.length == 0) {
            // forge-lint: disable-next-line(unused-return)
            SAFE_PROXY_FACTORY.createProxyWithNonce(SAFE_SINGLETON, _initializer(), uint256(projectId));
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

    function _setSender(address newSender) private {
        address previousSender = sender;
        sender = newSender;
        emit SenderUpdated(previousSender, newSender);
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
