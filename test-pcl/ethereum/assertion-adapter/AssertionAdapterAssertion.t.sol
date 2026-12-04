// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {Assertion} from "credible-std/Assertion.sol";
import {CredibleTest} from "credible-std/CredibleTest.sol";
import {PhEvm} from "credible-std/PhEvm.sol";
import {AssertionSpec} from "credible-std/SpecRecorder.sol";
import {Test} from "forge-std/Test.sol";

import {AssertionAdapter} from "../../../src/ethereum/integrations/AssertionAdapter.sol";
import {IAssertionAdapter} from "../../../src/ethereum/integrations/interfaces/IAssertionAdapter.sol";
import {ICredibleRegistry} from "../../../src/ethereum/interfaces/ICredibleRegistry.sol";

interface IAdapterProtectedProtocol {
    function protectedValue() external view returns (uint256);
}

contract ReadyRegistryMock {
    function isCredibleBlock() external pure returns (bool) {
        return false;
    }

    function lastCredibleBlock() external pure returns (uint256) {
        return 1;
    }
}

/// @notice Protocol fixture whose hook touches the assertion adopter before mutating protocol state.
/// @dev Because {IAssertionAdapter.check} is `view`, Solidity emits a STATICCALL to the adapter.
contract AdapterProtectedProtocolMock is IAdapterProtectedProtocol {
    IAssertionAdapter public adapter;
    uint256 public protectedValue;

    function setAdapter(IAssertionAdapter adapter_) external {
        require(address(adapter) == address(0), "Protocol: adapter already set");
        adapter = adapter_;
    }

    function mutate(uint256 newValue) external {
        adapter.check(false);
        protectedValue = newValue;
    }
}

/// @title AdapterExternalStateAssertion
/// @notice Protects one configured protocol target through an assertion adopted by its adapter.
/// @dev Registers at transaction end because adapter-relative storage and balance triggers observe
///      the adapter itself, while the protected value belongs to a separate protocol contract.
contract AdapterExternalStateAssertion is Assertion {
    uint256 internal constant MAX_PROTECTED_VALUE = 100;
    uint64 internal constant READ_GAS_LIMIT = 100_000;

    address public immutable protocol;

    constructor(address protocol_) {
        require(protocol_ != address(0), "AdapterAssertion: zero protocol");
        protocol = protocol_;
        registerAssertionSpec(AssertionSpec.Reshiram);
    }

    function triggers() external view override {
        registerTxEndTrigger(this.assertProtocolValueWithinLimit.selector);
    }

    /// @notice Checks the configured protocol's external state after a transaction touches adapter.
    /// @dev Reads the protocol target at PostTx and fails when its mutation exceeds the safe bound,
    ///      proving the adapter-owned assertion protects state that is not stored on the adopter.
    function assertProtocolValueWithinLimit() external view {
        PhEvm.StaticCallResult memory result = ph.staticcallAt(
            protocol, abi.encodeCall(IAdapterProtectedProtocol.protectedValue, ()), READ_GAS_LIMIT, _postTx()
        );
        require(result.ok && result.data.length == 32, "AdapterAssertion: protocol read failed");
        require(abi.decode(result.data, (uint256)) <= MAX_PROTECTED_VALUE, "AdapterAssertion: value too high");
    }
}

contract AssertionAdapterAssertionTest is Test, CredibleTest {
    AdapterProtectedProtocolMock internal protocol;
    AssertionAdapter internal adapter;

    function setUp() public {
        protocol = new AdapterProtectedProtocolMock();
        adapter = new AssertionAdapter(
            ICredibleRegistry(address(new ReadyRegistryMock())), 75, address(protocol), address(this)
        );
        protocol.setAdapter(adapter);
    }

    function _arm() internal {
        bytes memory createData =
            abi.encodePacked(type(AdapterExternalStateAssertion).creationCode, abi.encode(address(protocol)));
        cl.assertion(
            address(adapter), createData, AdapterExternalStateAssertion.assertProtocolValueWithinLimit.selector
        );
    }

    function test_staticCallToAdapterDispatchesAssertionForValidExternalMutation() public {
        _arm();
        protocol.mutate(100);

        assertEq(protocol.protectedValue(), 100);
    }

    function test_staticCallToAdapterDispatchesAssertionAndRejectsInvalidExternalMutation() public {
        _arm();
        vm.expectRevert(bytes("AdapterAssertion: value too high"));
        protocol.mutate(101);
    }
}
