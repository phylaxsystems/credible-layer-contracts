# Protocol integration: CredibleBlockGuard

CredibleBlockGuard is the on-chain protocol-function guard in this repository. Inherit it and
apply onlyCredibleBlock to state-changing entrypoints that require Credible Layer block protection.
See [where this Ethereum integration applies](REGISTRY.md#where-this-integration-applies).

~~~solidity
import {CredibleBlockGuard} from "credible-layer-contracts/src/ethereum/integrations/CredibleBlockGuard.sol";
import {ICredibleRegistry} from "credible-layer-contracts/src/ethereum/interfaces/ICredibleRegistry.sol";

contract Vault is CredibleBlockGuard {
    constructor(ICredibleRegistry registry) CredibleBlockGuard(registry) {}

    function withdraw(uint256 assets) external onlyCredibleBlock {
        // guarded protocol action
    }
}
~~~

## Runtime decision and ordering

The registry's authorised builder must execute
markCurrentBlockCredible(block.timestamp) in the *same block* before the guarded transaction.
The marker only marks that one block; a marker in a preceding block does not authorise the next
one.

For a non-bypassed caller, the guard:

1. allows the call if the current block is marked credible;
2. otherwise reverts with NonCredibleBlock while the registry's most recent credible block is
   no more than failOpenBlockThreshold() blocks old;
3. allows the call after that gap is **strictly greater** than the threshold.

The released registry guard defaults to ten blocks and permits an inheriting contract to override
the virtual threshold getter. It deliberately preserves two registry-specific behaviours that are
not part of a configurable mixin: construction requires an already-marked
registry, and an inheriting contract can set a nonzero caller bypass using
_setCredibleBlockBypass. Bypasses are an application-level escape hatch and must be protected
by the inheriting contract's own authorization.

isCurrentBlockAllowed() reports the same decision for its msg.sender, including that caller’s
bypass. failOpenActive() reports only stale-builder fail-open. Unlike the Safe guard, this generic
guard does **not** catch registry read failures: an unavailable or malformed registry read can
revert the protected call. Teams needing Safe-owner-path availability should use
CredibleSafeGuard.

On every chain, the registry also allows current-block calls with `tx.gasprice == 0`.
This applies to both the guarded call and isCurrentBlockAllowed(), without changing the actual
marker or the guard's readiness, fail-open, or caller-bypass policies. See
[Zero-gas-price simulations](REGISTRY.md#zero-gas-price-simulations) for RPC read semantics and
wallet compatibility limits.

## Test locally

~~~sh
forge test --match-path test/ethereum/integrations/CredibleBlockGuard.t.sol
~~~

The unit test uses deterministic Foundry block rolling. Run the live Anvil harness as a separate
integration check; it deploys the production registry, verifies the timestamp-bound marker, and
proves FIFO same-block marker-then-guarded ordering:

### Live harness checks

From the Git checkout's root, with `forge`, `cast`, `anvil` and `jq` on `PATH`, run the complete
sequence below. It covers argument errors, the counter fixture, nonempty/empty string state,
and aborting on a failed snapshot reset. These scripts are not included in the npm package.

~~~sh
bash examples/ethereum/protocol-guard/test/test-script-arguments.sh
bash examples/ethereum/protocol-guard/script/test-protocol-guard.sh
bash examples/ethereum/protocol-guard/test/test-string-state.sh
bash examples/ethereum/protocol-guard/test/test-snapshot-reset.sh
~~~
