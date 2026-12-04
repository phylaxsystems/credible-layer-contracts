// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

contract Adopter {}

contract OwnableAdopter {
    address public owner;

    constructor(address _owner) {
        owner = _owner;
    }
}
