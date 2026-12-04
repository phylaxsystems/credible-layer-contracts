# Safe integration: CredibleSafeGuard

`src/ethereum/integrations/CredibleSafeGuard.sol` gates Safe owner/multisig `execTransaction`
calls using the Credible Registry. It implements the Safe transaction-guard ERC-165 interface
(`0xe6d7a83a`). See [where this Ethereum integration applies](REGISTRY.md#where-this-integration-applies).
It is separate from `CredibleBlockGuard` because Safe availability has a different failure policy.

Read [admission requirements](#admission-requirements) before [deploying and installing](#deploy-and-install).
For an installed guard, use [removal and recovery](#removal-and-recovery) or
[planned upgrades and rollback](#planned-upgrades-and-rollback). Assertion policies and test
coverage are documented separately below.

## Admission requirements

The supported owner-transaction path is Safe **1.3.0, 1.4.0, 1.4.1 and 1.5.0**.
The guard does **not** intercept `execTransactionFromModule` or
`execTransactionFromModuleReturnData`. A pre-existing module, including a hidden orphan,
can execute and remove the guard. Installing on such a Safe is unsupported; neither upgrading
to 1.5.0 nor installing the guard repairs existing authorization.

Prefer a fresh proxy using a verified supported singleton, with `setup.to == address(0)`
(no setup delegatecall), no authorized modules, and no self fallback handler. Review its
complete history through installation, including intervening transactions. Existing Safes need
equivalent independently verified history showing that no unauthorized storage writes or module
authorizations remain. If that cannot be established, migrate assets to a fresh Safe.

**An empty `getModulesPaginated` result is not proof of owner-only authorization.** Safe checks
`modules[msg.sender]`, which can contain nonzero entries disconnected from the enumerated list.
Event history or best-effort mapping-preimage discovery alone is not proof either. The batch
generator rejects listed modules and self fallback handlers and requires
`SAFE_OWNER_ONLY_PROVENANCE_CONFIRMED=true` as an operator acknowledgement of a separate
provenance review. That flag is not on-chain proof. Recheck state and intervening transactions
immediately before signing/executing; the generator cannot enforce admission.

For assertions protecting the Safe itself, require an independently usable protocol manager.
Do not make the Safe its own manager, or use two Safes whose assertions can block each other's
recovery. Verify the actual manager, update/removal permissions and delays before onboarding;
see [removal and recovery](#removal-and-recovery). This is an operational requirement, not a
guard or deployment-script check. If using token-approval assertions, also review the
[hybrid-token limitation](#hybrid-token-approvals).

## Security decision

Before an owner-path execution, Safe calls `checkTransaction`. It first rejects direct Safe
self-calls to `enableModule(address)` and attempts to set the Safe as its own fallback handler.
**These restrictions never fail open.** Ordinary calls to other contracts with matching selectors
remain allowed. The remaining transactions pass through the credibility gate:

1. If `isCredibleBlock()` returns true, allow the transaction.
2. If a required registry probe reverts, has no code, exceeds its 50,000-gas budget, or returns
   malformed data, **fail open**.
3. Otherwise, fail open when the latest credible block is **strictly more** than
   `failOpenBlockThreshold` blocks behind. Equality stays blocked. A future last-credible-block
   value is treated as a broken read and also fails open.
4. Otherwise revert with `NonCredibleBlock`.

The registry's [zero-gas-price exception](REGISTRY.md#zero-gas-price-simulations) applies as well.
Delegatecalls, including MultiSend batches, use the same credibility/fail-open rules; the guard
does not inspect delegatecalled code or inner batch calls.

An unavailable, malformed, absent or malicious registry can remove credibility protection for
ordinary owner transactions. The deployment entrypoint checks code existence and response format,
including rejecting future block heights, before broadcasting. It does not authenticate the
implementation or guarantee future availability. Direct constructor calls skip this preflight.
Independently verify the registry address and code; an immutable address is not proof of soundness.

## Deploy and install

Use the Git checkout, with dependencies initialized, and run commands from its root. Replace the
example addresses and select your Foundry keystore account:

```sh
FOUNDRY_PROFILE=safe-guard \
CREDIBLE_REGISTRY=0x... \
FAIL_OPEN_BLOCK_THRESHOLD=75 \
INITIAL_PROTOCOL_MANAGER=0x... \
forge script script/ethereum/DeployCredibleSafeGuard.s.sol --rpc-url "$RPC_URL" \
  --account "<foundry-keystore-account>" --broadcast
```

The constructor fixes the registry, positive fail-open threshold and nonzero initial manager.
At roughly 12 seconds per Ethereum block, 75 blocks approximate 15 minutes; the comparison remains
strictly greater. Changing these values requires a new guard. `initialProtocolManager` declares an
intended manager; deployment does not register the guard or Safe in StateOracle or activate assertions.
Registration separately checks the caller through a registered admin verifier and records that
caller as manager. Verify the actual manager for each protected address with `StateOracle.getManager`.

After completing the admission review, generate an installation batch:

```sh
FOUNDRY_PROFILE=safe-guard \
SAFE_ADDRESS=0x... \
SAFE_GUARD_ACTION=install \
SAFE_OWNER_ONLY_PROVENANCE_CONFIRMED=true \
CREDIBLE_SAFE_GUARD=0x... \
forge script script/ethereum/GenerateSafeGuardBatch.s.sol --rpc-url "$RPC_URL"
```

This writes `safe-guard-output/install.json`. Import it into Safe Transaction Builder on the
matching chain. Verify the Safe self-target, zero value and decoded `setGuard` call, then use the
normal owner confirmation/execution flow. Safe must call itself through an owner-authorized
`execTransaction`; a direct owner call to `setGuard` is unauthorized.

The generator **does not sign, broadcast, call `execTransaction`, submit to the Safe Transaction
Service, or queue a transaction**. Its successful completion is not proof of installation.

## Removal and recovery

Generate a removal batch with:

```sh
FOUNDRY_PROFILE=safe-guard \
SAFE_ADDRESS=0x... \
SAFE_GUARD_ACTION=remove \
forge script script/ethereum/GenerateSafeGuardBatch.s.sol --rpc-url "$RPC_URL"
```

It writes `safe-guard-output/remove.json`. Review and execute it through the same owner flow;
it encodes `setGuard(address(0))`. Replacement uses the installation flow with the new guard.
Direct owner-signed removal/replacement still passes through the **currently installed** guard
and any active assertions. Modules have no supported recovery role. Removal ends the guard's
credibility protection and requires a new provenance review before reinstalling.

An active `SafeConfigLockAssertion` can reject removal in a credible block because the resulting
guard differs from `expectedGuard`; action assertions can also restrict recovery. Outside credible
blocks, fresh global markers prevent stale-builder fail-open. The timeout measures global marker
age, not this Safe's inability to transact, so waiting is not a guaranteed recovery procedure.

The independent manager must be able to repair or remove a blocking assertion without executing
through that Safe. Confirm its update/removal takes effect, including applicable delays, before
owners attempt removal in a credible block under the remaining policies. Guard removal alone
does not deactivate assertions. The guard's `initialProtocolManager` declaration does not prove
the Safe's actual manager relationship. Recheck recovery when managers or policies change.

This procedure still depends on management-path availability and credible-block inclusion. No new
recovery exemption or authority is introduced. Guard-only tests do not establish recovery with
all assertions active; the [historical registry-failure investigation](SAFE_GUARD_REGISTRY_FAILURE_REVIEW.md)
is background evidence, not an implemented recovery-only policy.

## Planned upgrades and rollback

`SafeConfigLockAssertion` compares the full proxy slot 0 at transaction start with its post-state
and every value returned by `ph.getStateChanges(safe, bytes32(0))`. Even a transient replacement
that is restored is rejected; writing the same value is allowed. It has no singleton constructor
parameter or implementation allowlist to repin.

**No singleton upgrades are permitted in transactions protected by an active configuration lock.**
Use one controlled maintenance interval:

1. The assertion manager deactivates the lock and confirms deactivation has taken effect.
   Deliberately disable or adjust any transaction-shape policy that blocks the migration too;
   removing the lock alone does not bypass another assertion.
2. Safe owners authorize and execute the reviewed upgrade. The guard may remain installed;
   delegatecall migrations still obey its credibility rules.
3. Verify the resulting singleton code, storage layout and Safe configuration. Reactivate the
   same configuration assertion, restore all other disabled policies, and confirm ordinary execution.

Rollback repeats these steps with the old implementation. The lock does not certify code already
installed when protection starts, including changes made during maintenance. Disabled assertions
offer no protection; keep the interval short and controlled. No module authority or delegatecall
exception is added. Owner/threshold policies still accept approved owner-set hashes and thresholds
at or above a configured minimum; they do not freeze every owner or threshold change.

## Assertion policies are separate from the guard

Use the pinned credible-std documentation for the
[transaction-shape policy](https://github.com/phylaxsystems/credible-std/blob/39f1cf1de1247258e4b0731d6a3e2d6fec21296c/src/protection/safe/README.md#policy-model)
and [configuration lock](https://github.com/phylaxsystems/credible-std/blob/39f1cf1de1247258e4b0731d6a3e2d6fec21296c/src/protection/safe/README.md#safe-config-lock-assertion).
These links work without the Git submodules, including when reading the npm package's guides.

For this integration, configure `SafeTxShapeAssertion` with `moduleExecutionEnabled=false`,
an empty module allowlist and explicit target/selector policies. Batches require configured
executor and inner-call policies. Configure `SafeConfigLockAssertion` for an empty module list;
enumeration is defense in depth, not proof that hidden authorization is absent. Assertions do not
protect transactions processed outside Credible enforcement, including unmarked fail-open blocks.

### Owner-approved messages

The pinned shape assertion accepts a final `address[] ownerSigningLibraries_` argument. It permits
direct owner-authorized delegatecalls to reviewed libraries' `signMessage(bytes)` with canonical
calldata and zero value. This does not grant module signing or MultiSend permission; batch policy
is separate. The guard itself has no signing-library configuration and cannot override an assertion.

Ordinary owner signatures, stored owner approvals and later empty-signature ERC-1271 validation
remain supported. Signature validation does not run the transaction guard. The config lock alone
does not enforce signing policy, and installing these protections does not revoke pre-existing approvals.

### Hybrid-token approvals

The pinned shape assertion does not safely support hybrid ERC-20/ERC-721 tokens. This is an
operational restriction, not an enforced rejection or automatic token-type detector.
`approve(address,uint256)` uses the same selector for a fungible amount and an NFT ID. The assertion
interprets it using the configured approval kind, not the token's behavior; configuring both kinds
for one token is rejected. On a hybrid:

- An ERC-20 cap covering an NFT ID can authorize that NFT's approval to an allowed spender.
  A cap below the ID does not demonstrate this bypass.
- An ERC-721 policy can admit `approve(operator, type(uint256).max)` while the token grants
  unlimited fungible allowance, even with `allowUnlimited=false` and without NFT holdings.

The [upstream Pandora ERC404 reproduction](https://github.com/phylaxsystems/credible-std/pull/125)
checks approval state, not completed asset theft. It requires an affected token, policy and
authorized execution path; it does not bypass Safe signatures. ERC-165 screening is insufficient
because that implementation does not advertise the ERC-721 interface.

Use reviewed ordinary ERC-20 implementations for ERC-20 approval policies. Having no NFTs today
is insufficient: some hybrids create NFT ownership on fungible receipt. Reassess token support
when adding tokens or changing implementations. Ordinary-token revocations remain supported:
`approve(spender, 0)` for ERC-20 and `approve(address(0), tokenId)` for ERC-721. Do not generalize
these predicates to hybrids: zero can mean NFT ID zero rather than allowance revocation. No new
adapter, restriction or recovery behavior is implemented by this warning.

## Verification and its limits

From the Git checkout's root:

```sh
FOUNDRY_PROFILE=safe-guard forge test --match-path test/ethereum/integrations/CredibleSafeGuard.t.sol
FOUNDRY_PROFILE=safe-guard forge test --match-path test/ethereum/integrations/CredibleSafeGuardScripts.t.sol
FOUNDRY_PROFILE=safe-guard forge test --match-path 'test/ethereum/integrations/safe/CredibleSafeGuard*.t.sol'
```

These deterministic Forge tests need no Anvil. The real Safe matrix exercises owner-signed
installation, credible/non-credible execution, strict threshold, removal, malformed-registry
fail-open, blocked direct module enablement, delegatecalls, both MultiSend variants, stored-message
signing, real signing libraries/handlers and both module entrypoints. Negative controls demonstrate
that listed/orphan modules remain unsafe, without replacing Safe runtime or using storage-write
cheatcodes. ERC-1271 bytes32 acceptance is checked on every version; the legacy bytes overload
exists only before 1.5.0. The unmodified 1.3 handler compiles with Solidity 0.7.6; modern units use 0.8.20.

| Safe release | Pinned revision |
| --- | --- |
| 1.3.0 | `186a21a74b327f17fc41217a927dea7064f74604` |
| 1.4.0 | `e870f514ad34cd9654c72174d6d4a839e3c6639f` |
| 1.4.1 | `21dc82410445637820f600c7399a804ad55841d5` |
| 1.5.0 | `dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be` |

For the combined assertion suites, use **PCL 1.5.1** for signing and **PCL 2.0.1** for singleton tests:

```sh
# With PCL 1.5.1 on PATH:
RUST_MIN_STACK=16777216 FOUNDRY_PROFILE=safe-signing-pcl pcl test
# With PCL 2.0.1 on PATH:
RUST_MIN_STACK=16777216 FOUNDRY_PROFILE=safe-singleton-pcl pcl test -vv
```

Signing tests combine the canonical guard with the pinned library assertions and cover owner
signing, shape policies and fail-open with modules still unauthorized. Real-proxy signature/config
checks retain proxy runtime. Function-trigger checks use the documented singleton-runtime workaround
for PCL's exactly-one-invocation helper; they do not prove full proxy/function-trigger integration.

Singleton regressions use real Safe 1.4.1/1.5.0 proxies, registry and guard. They cover persistent
and transient replacement rejection, unchanged nonce on rejection, upgrade/rollback with the lock
absent, and re-arming identical assertion configuration. The writer is test-only, not an approved
production migration helper. Omitting `cl.assertion` models the disabled interval; it does not
exercise external assertion-management APIs or activation/deactivation propagation. Transaction-shape
assertions are absent from that maintenance fixture. The pinned library also tests the 1.3.0–1.5.0
proxy matrix and module-pagination policy. Historical PCL 1.9.0 rejected two proxy invocations with
`Expected 1 assertion to be executed, but 2 were executed`; replacing proxy runtime is not equivalent
evidence of full proxy integration. An upgrade with all protections active is intentionally rejected.
