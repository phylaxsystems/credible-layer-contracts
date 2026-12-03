// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.20;

// Compile the real singleton and proxy artifacts with Safe's legacy pipeline.
import {Safe as Safe141} from "../../../lib/safe-smart-account/contracts/Safe.sol";
import {SafeProxy} from "../../../lib/safe-smart-account/contracts/proxies/SafeProxy.sol";
import {Safe as Safe150} from "../../../lib/safe-smart-account-1.5.0/contracts/Safe.sol";
