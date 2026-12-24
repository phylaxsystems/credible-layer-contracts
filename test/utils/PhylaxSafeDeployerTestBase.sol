// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {
    ISafe,
    SAFE_141_FALLBACK_HANDLER,
    SAFE_141_L2_SINGLETON,
    SAFE_141_PROXY_FACTORY,
    SAFE_141_PROXY_INIT_CODE_HASH,
    ISafeProxyFactory
} from "../../src/PhylaxSafeDeployer.sol";

interface ISafeOwners {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
}

interface ISafeProxyFactoryCreationCode {
    function proxyCreationCode() external pure returns (bytes memory);
}

/// @dev Claim signing and Safe checks written independently of PhylaxSafeDeployer.
abstract contract PhylaxSafeDeployerTestBase is Test {
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant CLAIM_TYPEHASH = keccak256("SafeClaim(bytes32 projectId,address signer)");

    function _claimDigest(address verifyingContract, uint256 chainId, bytes32 projectId, address signer)
        internal
        pure
        returns (bytes32)
    {
        bytes32 domainSeparator = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("PhylaxSafeDeployer"), keccak256("1"), chainId, verifyingContract)
        );
        bytes32 structHash = keccak256(abi.encode(CLAIM_TYPEHASH, projectId, signer));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    /// @dev A 65-byte `r,s,v` claim signature for `verifyingContract` on the current chain.
    function _signClaim(uint256 key, address verifyingContract, bytes32 projectId, address signer)
        internal
        view
        returns (bytes memory)
    {
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(key, _claimDigest(verifyingContract, block.chainid, projectId, signer));
        return abi.encodePacked(r, s, v);
    }

    /// @dev `owners == [expectedOwner]` also proves the deployer is no longer an owner.
    function _assertSoleOwner(address safe, address expectedOwner) internal view {
        address[] memory owners = ISafeOwners(safe).getOwners();
        assertEq(owners.length, 1);
        assertEq(owners[0], expectedOwner);
        assertEq(ISafeOwners(safe).getThreshold(), 1);
    }

    function _assertCanonicalProxyInitCodeHash() internal view {
        bytes memory creationCode = ISafeProxyFactoryCreationCode(SAFE_141_PROXY_FACTORY).proxyCreationCode();
        assertEq(
            keccak256(bytes.concat(creationCode, abi.encode(SAFE_141_L2_SINGLETON))), SAFE_141_PROXY_INIT_CODE_HASH
        );
    }

    /// @dev A real Safe 1.4.1 owned by `label`'s address, to stand in for the Phylax owner Safe.
    function _createOwnerSafe(string memory label) internal returns (address) {
        address[] memory owners = new address[](1);
        owners[0] = makeAddr(label);
        bytes memory initializer = abi.encodeCall(
            ISafe.setup, (owners, 1, address(0), "", SAFE_141_FALLBACK_HANDLER, address(0), 0, payable(address(0)))
        );
        return ISafeProxyFactory(SAFE_141_PROXY_FACTORY).createProxyWithNonce(SAFE_141_L2_SINGLETON, initializer, 0);
    }
}
