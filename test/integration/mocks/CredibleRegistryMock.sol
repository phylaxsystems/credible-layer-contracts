// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.13;

/// @notice Test double for the registry read surface. Its setters and no-argument helper drive
///         guard decision state only; they do not model the production timestamp-bound marker ABI.
contract CredibleRegistryMock {
    mapping(uint256 blockNumber => bool credible) internal _credible;
    uint256 internal _lastCredibleBlock;

    function setCredibleBlock(uint256 blockNumber, bool credible) external {
        _credible[blockNumber] = credible;
    }

    function setLastCredibleBlock(uint256 blockNumber) external {
        _lastCredibleBlock = blockNumber;
    }

    /// @dev Marks test state for the current block; this is not the production marker API.
    function markCurrentBlockCredible() external {
        _credible[block.number] = true;
        _lastCredibleBlock = block.number;
    }

    function isCredibleBlock() external view returns (bool) {
        return _credible[block.number];
    }

    function lastCredibleBlock() external view returns (uint256) {
        return _lastCredibleBlock;
    }
}
