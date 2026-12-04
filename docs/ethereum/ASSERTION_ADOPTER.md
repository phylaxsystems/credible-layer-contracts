# Assertion integration: AssertionAdapter

`AssertionAdapter` is an assertion adopter for a protocol hook: the hook calls `check(...)`, and
Credible builders execute the active assertions attached to the adapter. The adapter does not
execute assertions on-chain. It optionally gates the hook call using the
[Ethereum registry](REGISTRY.md#where-this-integration-applies).

## Deploy and register

The constructor fixes four values. There is no `owner()` function or setter for the caller,
registry, threshold, or initial manager; changing them requires a new adapter and updated hook wiring.
For a Foundry consumer using the [migration remapping](../REGISTRY_MIGRATION.md#foundry-consumers):

```solidity
import {AssertionAdapter} from "credible-layer-contracts/src/ethereum/integrations/AssertionAdapter.sol";
import {ICredibleRegistry} from "credible-layer-contracts/src/ethereum/interfaces/ICredibleRegistry.sol";

contract AdapterDeployment {
    function deploy(ICredibleRegistry registry, address hook, address manager)
        external returns (AssertionAdapter)
    {
        return new AssertionAdapter(registry, 75, hook, manager);
    }
}
```

The registry, hook and manager must be nonzero, the threshold must be positive, and the registry
must already have marked at least one block. Only the configured hook may call `check`, even
when passing `false`. Arrange any hook-specific authorization separately in the protocol.

`initialProtocolManager` is a declaration, not an ownership check or automatic registration.
StateOracle's `registerAssertionAdopter(adapter, verifier, data)` requires a registered admin
verifier to approve the caller and, when enabled, the caller whitelist to admit it. StateOracle
then records that caller as manager. `AdminVerifierOwner` cannot verify this adapter because it
has no `owner()` function. A supported route is a registered `AdminVerifierWhitelist` whose
authorized administrator has explicitly approved the adapter/caller pair. Coordinate that setup
with the deployment's operators; deploying this example does not perform it.

Verify `StateOracle.getManager(adapter)` after registration. The manager must then attach
assertions accepted by a registered DA verifier and wait for their activation timelock. Neither
deployment nor a successful `check` proves that any assertions have been registered or activated.

## What check does

- `check(false)` checks the caller but skips all registry reads. It still touches the adapter,
  allowing its active assertions to run when a Credible builder processes the transaction.
- `check(true)` requires registry credibility **while the builder window is live**. It allows
  an unmarked block once `block.number - lastCredibleBlock` is strictly greater than the
  configured threshold; equality remains blocked.
- Registry read failures propagate as reverts, and a future last-credible-block value reverts.
  Unlike `CredibleSafeGuard`, this adapter does not fail open on broken registry reads.
- The registry's [zero-gas-price exception](REGISTRY.md#zero-gas-price-simulations) also applies.
  A passing zero-price simulation is not evidence of an actual builder marker.

Thus `check(true)` is not an unconditional assertion-enforcement guarantee. After stale-builder
fail-open, or with the gate disabled, a non-Credible builder can include the transaction without
executing the adapter's assertions.

## Test

```sh
forge test --match-path test/ethereum/integrations/AssertionAdapter.t.sol
FOUNDRY_PROFILE=assertion-adapter-pcl pcl test
```
