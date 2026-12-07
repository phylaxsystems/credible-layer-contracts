// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {Test} from "forge-std/Test.sol";
import {CredibleTest} from "credible-std/CredibleTest.sol";
import {SafeTxShapeAssertion} from "credible-std/protection/safe/SafeTxShapeAssertion.sol";
import {SafeTxShapeHelpers} from "credible-std/protection/safe/SafeTxShapeHelpers.sol";
import {MultiSend} from "../../../lib/safe-smart-account/contracts/libraries/MultiSend.sol";
import {ERC20} from "@openzeppelin-v5.6.1/contracts/token/ERC20/ERC20.sol";

// Executes calls, but does not model Safe authorization or proxy dispatch.
contract AllowanceCaller {
    function execTransactionFromModule(address to, uint256 value, bytes calldata data, uint8 operation)
        external
        returns (bool)
    {
        bool success;
        if (operation == 0) (success,) = to.call{value: value}(data);
        else (success,) = to.delegatecall(data);
        require(success);
        return success;
    }
}

contract AllowanceToken is ERC20 {
    constructor(address owner) ERC20("Allowance test", "TEST") {
        _mint(owner, 1_000);
    }

    function increaseAllowance(address spender, uint256 value) external returns (bool) {
        _approve(msg.sender, spender, allowance(msg.sender, spender) + value);
        return true;
    }
}

contract AllowanceSpender {
    function spend(AllowanceToken token, address owner, uint256 amount) external {
        require(token.transferFrom(owner, address(this), amount));
    }
}

contract SafeAllowancePolicyTest is Test, CredibleTest {
    AllowanceSpender internal spender;
    AllowanceCaller internal caller;
    AllowanceToken internal token;
    MultiSend internal multiSend;

    function setUp() public {
        caller = new AllowanceCaller();
        token = new AllowanceToken(address(caller));
        spender = new AllowanceSpender();
        multiSend = new MultiSend();
    }

    function testMaximumCapDoesNotPermitUnlimitedAllowance() public {
        _seedAndArm(7, type(uint256).max, false);
        vm.expectRevert();
        _increase(false, type(uint256).max - 7);
        assertEq(token.allowance(address(caller), address(spender)), 7);
    }

    function testMaximumCapDoesNotPermitBatchedUnlimitedAllowance() public {
        _seedAndArm(7, type(uint256).max, false);
        vm.expectRevert();
        _increase(true, type(uint256).max - 7);
        assertEq(token.allowance(address(caller), address(spender)), 7);
    }

    function testFuzzUnlimitedFlagSurvivesDependencyUpdates(bool batch, bool allowUnlimited, bool maximumCap) public {
        _seedAndArm(7, maximumCap ? type(uint256).max : 100, allowUnlimited);
        if (!allowUnlimited) vm.expectRevert();
        _increase(batch, type(uint256).max - 7);
        assertEq(token.allowance(address(caller), address(spender)), allowUnlimited ? type(uint256).max : 7);
    }

    function testFuzzFiniteCapSurvivesDependencyUpdates(bool batch, bool allowUnlimited, uint8 offset) public {
        offset = uint8(bound(offset, 0, 2));
        _seedAndArm(37, 100, allowUnlimited);
        if (offset == 2) vm.expectRevert();
        _increase(batch, 62 + uint256(offset));
        assertEq(token.allowance(address(caller), address(spender)), offset == 2 ? 37 : 99 + uint256(offset));
    }

    function testTransientGrantSpendRevokeRollsBack() public {
        _seedAndArm(0, 100, false);
        vm.expectRevert(
            abi.encodeWithSelector(
                SafeTxShapeHelpers.SafeTxShapeApprovalAmountAboveCap.selector,
                address(token),
                address(spender),
                uint8(2),
                uint256(120),
                uint256(100)
            )
        );
        _grantSpendRevoke(120);
        assertEq(token.balanceOf(address(caller)), 1_000);
        assertEq(token.balanceOf(address(spender)), 0);
        assertEq(token.allowance(address(caller), address(spender)), 0);
    }

    function testFuzzGrantSpendRevokeHonorsCap(uint8 grant) public {
        uint256 amount = bound(grant, 2, 200);
        _seedAndArm(0, 100, false);
        if (amount > 100) vm.expectRevert();
        _grantSpendRevoke(amount);
        uint256 spent = amount > 100 ? 0 : amount;
        assertEq(token.balanceOf(address(caller)), 1_000 - spent);
        assertEq(token.balanceOf(address(spender)), spent);
        assertEq(token.allowance(address(caller), address(spender)), 0);
    }

    function _grantSpendRevoke(uint256 amount) internal {
        bytes memory actions = bytes.concat(
            _action(address(token), abi.encodeCall(token.increaseAllowance, (address(spender), amount / 2))),
            _action(address(token), abi.encodeCall(token.increaseAllowance, (address(spender), amount - amount / 2))),
            _action(address(spender), abi.encodeCall(spender.spend, (token, address(caller), amount))),
            _action(address(token), abi.encodeCall(token.approve, (address(spender), 0)))
        );
        caller.execTransactionFromModule(address(multiSend), 0, abi.encodeCall(multiSend.multiSend, (actions)), 1);
    }

    function _seedAndArm(uint256 initial, uint256 cap, bool allowUnlimited) internal {
        caller.execTransactionFromModule(
            address(token), 0, abi.encodeCall(token.approve, (address(spender), initial)), 0
        );
        SafeTxShapeHelpers.TargetPolicy[] memory targets = new SafeTxShapeHelpers.TargetPolicy[](1);
        targets[0] = SafeTxShapeHelpers.TargetPolicy(address(token), true, false, false, false);
        SafeTxShapeHelpers.ApprovalPolicy[] memory approvals = new SafeTxShapeHelpers.ApprovalPolicy[](2);
        approvals[0] = SafeTxShapeHelpers.ApprovalPolicy(address(token), address(spender), 2, cap, allowUnlimited);
        approvals[1] = SafeTxShapeHelpers.ApprovalPolicy(address(token), address(spender), 1, cap, allowUnlimited);
        SafeTxShapeHelpers.BatchExecutorPolicy[] memory batches = new SafeTxShapeHelpers.BatchExecutorPolicy[](1);
        batches[0] =
            SafeTxShapeHelpers.BatchExecutorPolicy(address(multiSend), MultiSend.multiSend.selector, true, 4, false);
        cl.assertion(
            address(caller),
            abi.encodePacked(
                type(SafeTxShapeAssertion).creationCode,
                abi.encode(
                    targets,
                    new SafeTxShapeHelpers.SelectorPolicy[](0),
                    batches,
                    approvals,
                    false,
                    new address[](0),
                    new address[](0)
                )
            ),
            SafeTxShapeAssertion.assertSafeApprovalPolicy.selector
        );
    }

    function _increase(bool batch, uint256 value) internal {
        if (!batch) {
            caller.execTransactionFromModule(
                address(token), 0, abi.encodeCall(token.increaseAllowance, (address(spender), value)), 0
            );
            return;
        }
        bytes memory first = abi.encodeCall(token.increaseAllowance, (address(spender), 11));
        bytes memory second = abi.encodeCall(token.increaseAllowance, (address(spender), value - 11));
        bytes memory transactions = bytes.concat(_action(address(token), first), _action(address(token), second));
        caller.execTransactionFromModule(address(multiSend), 0, abi.encodeCall(multiSend.multiSend, (transactions)), 1);
    }

    function _action(address target, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(0), target, uint256(0), data.length, data);
    }
}
