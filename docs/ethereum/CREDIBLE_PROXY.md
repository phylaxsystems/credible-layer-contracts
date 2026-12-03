# Protocol integration: CredibleProxy

CredibleProxy adds the [CredibleBlockGuard](PROTOCOL_GUARD.md) check to selected functions of an
already-deployed upgradeable contract without changing its implementation. Point the existing proxy
at a CredibleProxy, which forwards to the original implementation:

~~~text
existing proxy --delegatecall--> CredibleProxy --delegatecall--> original implementation
~~~

Both hops are delegatecalls, so the protocol keeps its address, storage, balances and `msg.sender`.
On each call, CredibleProxy looks up the selector in its guarded list. A guarded call must pass
the same check as `onlyCredibleBlock`. Every other call is forwarded unchanged.

Empty calldata (with or without ETH) uses selector `0x00000000`. Leave that selector unguarded to
preserve passive receives; add it to `guardedSelectors` or enable it with `setGuardedSelectors`
to apply the same guard and queue policy to the implementation's `receive` or payable fallback.
This is a shared selector bucket, not an empty-calldata-only switch: short calldata is zero-padded,
so `0x00`, `0x0000`, `0x000000`, and calldata starting with `0x00000000` share the policy. In queue
mode, a blocked zero-value empty call emits `CredibleCallQueued(caller, "")` without executing the
implementation; a blocked call carrying ETH reverts with `QueuedCallWithValue`.

## Supported hosts

CredibleProxy is for hosts whose upgrade logic lives in the proxy: Transparent, Beacon, and custom
proxies such as Lighter's. UUPS hosts are not supported. CredibleProxy does not answer
`proxiableUUID()`, so a UUPS host refuses to upgrade to it.

## Configuration

All configuration lives in the hop's own storage, never in the protocol's:

| Setting | Stored in the hop as |
| --- | --- |
| implementation, guarded selectors, admin, queue mode | ordinary state variables |
| bypassed callers | the inherited CredibleBlockGuard namespace, reused as is |

The state variables occupy the hop's slots 0 to 3. The hop only reads them when running on its own
address; through the protocol it reads them with a staticcall instead, so they never alias the
protocol's own slots.

The constructor sets the initial values:

~~~solidity
new CredibleProxy(
    registry,              // ICredibleRegistry; must already have a marked block
    currentImplementation, // the address the existing proxy points at today
    guardedSelectors,      // bytes4[], at least one distinct selector that requires a credible block
    admin,                 // the only account that can change the configuration; address(0) fixes it
    false                  // queueNonCredibleCalls; see below, leave false unless you are sure
);
~~~

Running through the protocol, the hop reads its configuration with a staticcall to its own
address: one call per call to the protocol returns the implementation and whether the selector is
guarded, and a guarded call makes a second one for the caller's bypass. Measured against the same
protocol without the hop, that costs about 4.7k gas on an unguarded call. A guarded call costs
about 7.7k, which includes the credible-block check itself.

### Changing the configuration

The admin calls the hop directly. The hop stays installed, so a new protocol version does not need
a new hop:

~~~solidity
hop.setCredibleProxyImplementation(newImplementation); // the protocol ships a new version
hop.setGuardedSelectors(selectorsToAdd, true);         // guard more functions
hop.setGuardedSelectors(selectorsToRemove, false);     // stop guarding some
hop.setCredibleBlockBypass(account, true);             // let account call guarded functions anytime
hop.setQueueNonCredibleCalls(false);
hop.setCredibleProxyAdmin(newAdmin);                   // address(0) fixes the configuration
~~~

`setCredibleProxyImplementation` applies the same checks as the constructor. `setGuardedSelectors`
reverts when adding a selector that is already guarded, and when removing one that is not. Removing every selector leaves a hop
that forwards every call unchecked. Called through the protocol, the setters revert with
`UnexpectedDelegateCall`. Each change emits an event from the hop: `CredibleProxyImplementationSet`,
`GuardedSelectorSet`, `CredibleBlockBypassSet`, `QueueNonCredibleCallsSet` or
`CredibleProxyAdminSet`.

> [!WARNING]
> The admin can point the protocol at any code, so it holds the same power as the protocol's
> upgrade authority. Set it to that authority: the timelock, multisig or ProxyAdmin owner that
> already controls upgrades. Any other account is a second way to upgrade the protocol, one that
> skips the existing delays.

If the new implementation needs initialization, run it in the same transaction as
`setCredibleProxyImplementation`, for example as one timelock batch. Otherwise anyone can call an
unprotected initializer first.

The configuration belongs to the hop, not to the protocol. If several protocols install the same
hop, they share it, and one change applies to all of them.

## Parity with CredibleBlockGuard

CredibleProxy inherits CredibleBlockGuard, so the runtime decision is identical:

- caller bypass, then stale-builder fail-open, then the current-block credible check;
- the default ten-block fail-open threshold, strictly greater;
- the registry-readiness check at construction;
- the same errors (`NonCredibleBlock`, `CredibleRegistryNotReady`, `ZeroBypassAddress`, …).

The guard's getters (`isCurrentBlockAllowed()`, `failOpenActive()`, `isCredibleBlockBypass()`) are
also callable on the protocol's address and answer from the hop's storage.
CredibleBlockGuard's `isCredibleBlockBypass` is `virtual` so the hop can do that, and
`isCurrentBlockAllowed` reads the bypass through it. Contracts that inherit the guard directly are
unaffected.

CredibleProxy writes nothing to the protocol's storage, so it never touches the protocol's layout.

## Queue mode

> [!WARNING]
> Queue mode has two costs, and every deployment that enables it accepts both:
>
> - **Queued calls run as the resubmitter.** They are executed later by whoever resubmits them, so
>   `msg.sender` is the resubmitter, not the original caller. Any guarded function that reads
>   `msg.sender` for authorization, accounting or recipients will fail, or act for the resubmitter.
> - **Queued calls look successful to the caller.** A queued call returns success with no return
>   data. Any contract caller that does not decode return data carries on as if the call had taken
>   effect. That includes OpenZeppelin `SafeERC20`, which treats empty return data from a contract
>   as success, and every high-level call to a guarded function that returns nothing. A vault that
>   calls a guarded `transferFrom` through `safeTransferFrom` would credit a deposit that never
>   moved.
>
> Only enable queue mode when every guarded function is safe for anyone to call with the same
> calldata, and safe for its callers to see succeed without effect. The `CredibleCallQueued`
> event is the only signal that a call was queued rather than executed. Calls cannot be queued
> any other way: reverting would also revert the event, so nothing would be recorded.

With `queueNonCredibleCalls = true`, a guarded call outside an allowed block does not revert. It
emits `CredibleCallQueued(caller, data)` from the protocol's address and returns successfully with
no effect and no return data.

To run a queued call, resubmit its `data` to the protocol's address, through the same entrypoint,
once the block is allowed. An off-chain worker can watch for `CredibleCallQueued` and send each
payload in a credible block. A resubmitted call goes through the hop like any other call; in an
allowed block it is forwarded instead of queued. The hop does not record queued calls or check that
a resubmitted payload was queued, so deduplication and ordering are the worker's job.

Also consider before enabling:

- Contract callers that decode return data revert on a queued call, because there is none to
  decode. Callers that do not decode it see success; see the warning above.
- Guarded calls with `msg.value` are rejected outside allowed blocks rather than queued.

## Compatibility

- **Selector collisions.** CredibleProxy's own functions shadow any implementation function
  with the same selector: the CredibleBlockGuard getters, the configuration getters
  (`credibleProxyImplementation()`, `credibleProxyAdmin()`, `queuesNonCredibleCalls()`,
  `guardedSelectors()`, `isGuardedSelector(bytes4)`, `credibleProxyRoute(bytes4)`), the setters
  (`setCredibleProxyImplementation(address)`, `setGuardedSelectors(bytes4[],bool)`,
  `setCredibleBlockBypass(address,bool)`, `setQueueNonCredibleCalls(bool)`,
  `setCredibleProxyAdmin(address)`). Compare `forge inspect CredibleProxy methodIdentifiers` with
  the implementation's ABI before installing.
  Guarding one of these selectors has no effect, because those calls are answered by the hop and
  never reach the guard.
- **Already-guarded implementations.** The constructor and `setCredibleProxyImplementation` revert
  with `ImplementationAlreadyGuarded` if the implementation inherits CredibleBlockGuard (it answers
  `credibleRegistry()`). The hop would shadow the implementation's guard functions, so its bypasses
  could no longer be read or managed. Upgrade the implementation to guard more functions instead.
- **Implementation-specific install hooks.** If the existing proxy calls a hook on the new target
  during upgrade (for example, Lighter's `upgrade(bytes)`), CredibleProxy forwards that hook to
  the original implementation. Check that the hook tolerates being re-run, or upgrade through a
  path that skips it.
- **Uninstall** by pointing the existing proxy back at an implementation.

## Test locally

~~~sh
forge test --match-path test/ethereum/integrations/CredibleProxy.t.sol
~~~

The suite installs CredibleProxy behind a transparent-style host proxy. A fuzz test drives
CredibleBlockGuard and the proxied host through the same states and checks that they agree.
