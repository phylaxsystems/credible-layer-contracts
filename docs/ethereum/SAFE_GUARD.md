# Safe integration: CredibleSafeGuard

The canonical CredibleSafeGuard lives at `src/ethereum/integrations/CredibleSafeGuard.sol`.
It is a Safe transaction guard that gates Safe owner/multisig execTransaction
executions on the Credible Registry and implements the Safe transaction guard ERC-165 interface
(0xe6d7a83a). It is separate from the generic CredibleBlockGuard because Safe availability has a
different failure policy.

## Security decision

Before an owner-path Safe execution, Safe calls checkTransaction. It first rejects direct
Safe self-calls to `enableModule(address)` and attempts to set the Safe as its own fallback
handler. **These direct self-call restrictions never fail open.** The remaining transactions,
including delegatecalls and MultiSend batches, pass through the credibility gate:

1. If isCredibleBlock() says true, the transaction is allowed.
2. If a required registry probe reverts, has no code, exceeds the bounded 50k gas probe, or
   returns malformed data, the guard **fails open**.
3. If the current block is not credible but the latest credible block is more than
   failOpenBlockThreshold blocks behind, it also **fails open**.
4. Otherwise it reverts with NonCredibleBlock.

The stale-builder comparison is strict: a gap equal to the threshold remains blocked. A registry
claiming a future last-credible block is treated as broken and fails open. This policy means an
unavailable, malformed, absent, or malicious registry can remove credibility protection for owner
transactions; it never intentionally freezes the Safe owner path. The deployment script validates
the registry address and both read responses before it broadcasts, but that cannot protect against
a registry changing or becoming unavailable later.

## Scope and Safe boundaries

Install or remove a transaction guard through an owner-authorized Safe self-call:
safe.execTransaction(safe, 0, abi.encodeCall(setGuard, (...)), ...). A direct call from an owner
to setGuard is not authorized.

The guard covers the **owner transaction path on Safe 1.3.0, 1.4.0, 1.4.1, and 1.5.0**.
Direct module enablement and self fallback handlers are rejected even during builder outages
and registry failures. The self fallback restriction matches newer Safe releases.
Ordinary calls to other contracts with matching selectors remain allowed.

**Delegatecalls, including MultiSend batches, are allowed under the same credibility/fail-open
rules.** The guard does not inspect delegatecalled code or inner batch calls.

The guard does **not** intercept `execTransactionFromModule` or
`execTransactionFromModuleReturnData`. A pre-existing module, including a hidden orphan,
can still execute and remove the guard. Installing this guard on such a Safe is unsupported;
neither upgrading to 1.5.0 nor installing the guard repairs existing authorization.

### Required clean starting state

Prefer a fresh proxy using a verified supported singleton, with `setup.to == address(0)`
(no setup delegatecall), no authorized modules, and no self fallback handler. Review its
complete history through guard installation, including setup and any transactions between
creation and installation. Existing Safes require equivalent independently verified history
showing that no unauthorized storage writes or module authorizations remain. If that cannot
be established, migrate assets to a fresh Safe rather than certify the existing one.

**An empty `getModulesPaginated` result is not proof of owner-only authorization.** Safe checks
`modules[msg.sender]`, which may contain nonzero entries disconnected from the enumerated list.
Event history or best-effort mapping-preimage discovery alone is not proof either.
The installation generator rejects listed modules and self fallback handlers, and requires
`SAFE_OWNER_ONLY_PROVENANCE_CONFIRMED=true` as an operator acknowledgement of the separate
provenance review. That flag is not an on-chain proof. Recheck the state and intervening
transactions immediately before signing/executing; the generator cannot enforce admission.

For the assertion stack, configure `SafeTxShapeAssertion` with `moduleExecutionEnabled=false`,
an empty module allowlist, and explicit target/selector policies. Its independent delegatecall
policy is unchanged: batches require configured executor and inner-call policies. Configure
`SafeConfigLockAssertion` for the empty module list only. Its enumeration check is defense in
depth, not proof that hidden authorization is absent. Assertions do not protect unmarked blocks.

### Recovery and maintenance

Direct owner-signed `CALL` transactions, including `setGuard(0)` or guard replacement, retain
the existing credibility/fail-open rules. Removing/replacing the guard ends its credibility
protection and requires a new provenance review before reinstalling. Modules have no supported
recovery role. Any separate assertion locking the guard must also permit the designated owner
recovery route; the guard-only tests do not establish that integration.

Delegatecall-based migrations and signing helpers are subject to the same credibility gate
as other owner transactions. For an assertion-protected upgrade, deactivate the configuration
assertion and deliberately disable or adjust any transaction-shape assertion that blocks the
migration. The guard can remain installed. Execute the reviewed upgrade, verify the new
implementation, storage layout and Safe configuration, then reactivate the same configuration
assertion. The configuration lock compares the singleton slot against its transaction-start value; it has no
singleton constructor parameter to repin and does not certify the implementation installed during
maintenance. Restore any other disabled policies before resuming protected operation.

The guard is ABI-compatible with Safe transaction guards. The real compatibility matrix executes
owner-signed installation, credible/non-credible execution, strict threshold behavior, recovery
removal, malformed-registry fail-open, blocked direct module enablement, unrestricted delegatecalls,
MultiSend and MultiSendCallOnly batches, stored-message signing with the real signing libraries and compatibility
handlers, and both module entrypoints against the pinned Safe releases below. ERC-1271 bytes32
acceptance is checked on every version; the legacy bytes overload exists only before 1.5.0.
It tests the canonical registry guard using `isCredibleBlock()`. No library guard changes or
dependency update are required. Negative controls demonstrate that pre-existing listed/orphan modules
remain unsafe; no Safe runtime replacement or storage-write cheatcode is used in this matrix.
The unmodified 1.3 handler is compiled separately with Solidity 0.7.6; modern tests retain 0.8.20:

| Safe release | Pinned revision |
| --- | --- |
| 1.3.0 | `186a21a74b327f17fc41217a927dea7064f74604` |
| 1.4.0 | `e870f514ad34cd9654c72174d6d4a839e3c6639f` |
| 1.4.1 | `21dc82410445637820f600c7399a804ad55841d5` |
| 1.5.0 | `dc437e8fba8b4805d76bcbd1c668c9fd3d1e83be` |

Run it with:

```sh
FOUNDRY_PROFILE=safe-guard forge test \
  --match-path 'test/ethereum/integrations/safe/CredibleSafeGuard*.t.sol'
```

## Owner-approved messages

The pinned `SafeTxShapeAssertion` accepts a final `address[] ownerSigningLibraries_`
constructor argument. It permits only direct owner-authorized delegatecalls to those
reviewed libraries' `signMessage(bytes)` function, with canonical calldata and zero value.
This is assertion configuration only: the on-chain guard has no signing-library configuration.
Leave module execution disabled; adding a signing library to the assertion does not grant
module signing or MultiSend permission. Batch permissions are configured separately.

Ordinary owner signatures, stored owner approvals, and later empty-signature ERC-1271
validation remain supported. Signature validation does not run the transaction guard.
`SafeConfigLockAssertion` alone does not enforce this policy, and pre-existing approvals
are not revoked. See the [canonical signing policy and test limitations](../../lib/credible-std/src/protection/safe/README.md#policy-model).
CI runs its signing regression suite against Safe 1.3.0, 1.4.0, 1.4.1 and 1.5.0.

Combined tests live in `test-pcl/ethereum/safe-signing`: they reuse the library's assertion cases with
this repository's canonical `CredibleSafeGuard`, not the library's guard copy. They check
owner signing with the guard and configuration lock, each shape policy with the guard, and
signing after fail-open while disabled modules remain unauthorized by Safe. Run with PCL 1.5.1:

```sh
RUST_MIN_STACK=16777216 FOUNDRY_PROFILE=safe-signing-pcl pcl test
```

Real-proxy signature/configuration checks retain the upstream proxy runtime. Function-trigger
assertion checks reuse the documented singleton-runtime workaround for PCL's exactly-one
invocation helper; they do not establish full proxy/function-trigger integration coverage.

## Recovery precaution for assertion-protected Safes

For now, use an independently usable protocol manager for assertions protecting the Safe
itself. Do not make that Safe its own protocol manager. Avoid circular dependencies too: two
Safes managing each other's assertions are not independent recovery paths if either can block
the other's recovery. The manager must be able to update or remove the Safe's assertions without
requiring a transaction through that Safe.

This is an **operational onboarding requirement**, not a check enforced by the guard or the
deployment scripts. Verify the actual manager registered for the Safe's assertions; the guard's
`initialProtocolManager` field alone does not establish that relationship. Recheck the recovery
path when changing managers or assertion policies.

An active `SafeConfigLockAssertion` can reject owner-signed guard removal in a credible block
because the resulting guard no longer matches `expectedGuard`. Other action assertions can
also restrict recovery calls. Outside a credible block, the guard blocks removal while global
credible-block markers remain fresh. Waiting for the fail-open timeout is therefore not a
guaranteed recovery procedure: it measures global marker age, not how long this Safe has been
unable to transact. The guard-only compatibility tests above do not prove recovery with all
assertions active.

Before onboarding, identify the independent manager, verify its assertion-update/removal
permissions and applicable delays, and establish how it will repair or remove a blocking
assertion. After the change takes effect, owners can attempt guard removal in a credible block
under the remaining policies. Guard removal alone does not deactivate assertions. This procedure
still depends on the management path being available and the Safe obtaining credible-block
inclusion; it is not a guarantee against every source of lockout.

No new recovery exemption or authority is introduced, and existing fail-open behavior remains
unchanged. A future policy investigation would
verify the assertion-management recovery path and decide whether this deadlock concern needs
onboarding enforcement or an explicit recovery primitive.

## Current limitation: hybrid-token approvals

`CredibleSafeGuard` checks block credibility, not token approval semantics. When pairing it with
credible-std's `SafeTxShapeAssertion`, be aware that its approval policy does not safely support
hybrid ERC-20/ERC-721 tokens. Remediation is deferred; this is a documented limitation, not an
enforced rejection of hybrid tokens.

ERC-20 and ERC-721 share `approve(address,uint256)`, but the number means a fungible allowance
in one standard and an NFT ID in the other. The assertion interprets it using the configured
approval kind, not the token's actual behavior. Configuring both kinds for one token is rejected.
On a hybrid token this can allow either of the following:

- An ERC-20 amount cap that covers an NFT ID can authorize approval of that NFT to an allowed
  spender, giving the spender permission to transfer the NFT instead of the intended fungible
  allowance. A cap below the NFT ID does not demonstrate this bypass.
- An ERC-721 operator policy can accept `approve(operator, type(uint256).max)` as an NFT approval
  while the token creates an unlimited fungible allowance, even when `allowUnlimited` is false.
  The operator could then spend the Safe's fungible tokens, subject to other protections.

These effects are demonstrated against upstream Pandora ERC404 in
[credible-std's reproduction](https://github.com/phylaxsystems/credible-std/pull/125). They require
an affected token, policy configuration, and authorized execution path; they do not bypass Safe
signatures. The reproduction verifies approval state, not a completed asset theft. ERC-165
screening alone is insufficient: that implementation does not advertise the ERC-721 interface.

For now, deployments should use reviewed ordinary ERC-20 implementations with ERC-20 approval
policies and must not configure hybrids as ordinary tokens. Having no NFTs today is not enough:
some hybrids create NFT ownership when fungible tokens arrive, and the ERC-721-policy mismatch
above grants fungible allowance without requiring NFT holdings. This is an operational restriction,
not automatic token-type detection; reassess it when adding tokens or when their implementations
change.

Existing revocation behavior is unchanged. For ordinary configured tokens, ERC-20
`approve(spender, 0)` clears an allowance and ERC-721 `approve(address(0), tokenId)` clears an NFT
approval. Do not assume these predicates are safe for arbitrary hybrids: a zero numeric argument
can refer to NFT ID zero instead of a fungible revocation. Future remediation must preserve genuine
revocations without allowing a grant in the other domain. No adapter, new restriction, or change
to Safe recovery behavior is introduced by documenting this limitation.

## Deploy and install

~~~sh
FOUNDRY_PROFILE=safe-guard \
CREDIBLE_REGISTRY=0x... \
FAIL_OPEN_BLOCK_THRESHOLD=75 \
INITIAL_PROTOCOL_MANAGER=0x... \
forge script script/ethereum/DeployCredibleSafeGuard.s.sol --rpc-url "$RPC_URL" \
  --account <foundry-keystore-account> --broadcast
~~~

The deployment script uses Foundry’s selected broadcast account and validates the registry before
broadcasting. The constructor takes the registry, fail-open block threshold, and initial protocol
manager only. Signing and batch restrictions, if desired, belong to the separately configured
assertion policy; the guard cannot override an assertion rejecting a call.

To create a Safe Transaction Builder import file:

~~~sh
FOUNDRY_PROFILE=safe-guard \
SAFE_ADDRESS=0x... \
SAFE_GUARD_ACTION=install \
SAFE_OWNER_ONLY_PROVENANCE_CONFIRMED=true \
CREDIBLE_SAFE_GUARD=0x... \
forge script script/ethereum/GenerateSafeGuardBatch.s.sol --rpc-url "$RPC_URL"
~~~

It writes safe-guard-output/install.json (or remove.json). The generator **does not sign,
broadcast, call execTransaction, submit to the Safe Transaction Service, or queue a Safe
transaction**. Import the JSON into Safe Transaction Builder on the matching chain, verify the
Safe self-target, zero value, and decoded setGuard call, then use the Safe’s normal owner
confirmation and execution flow.

## Test locally

~~~sh
FOUNDRY_PROFILE=safe-guard forge test --match-path test/ethereum/integrations/CredibleSafeGuard.t.sol
~~~

These deterministic Foundry tests need no Anvil node.

## Singleton configuration lock

`SafeConfigLockAssertion` reads the proxy's raw slot 0 before the transaction and
requires its post-state and every value returned by `ph.getStateChanges(safe, bytes32(0))`
to equal that starting value. Even a temporary implementation change that is restored
is rejected. Comparison uses all 32 bytes, before trusting Safe getters. Writing the
same value is allowed. No implementation address or allowlist is configured, and the
existing constructor encoding is unchanged.

**No upgrades are permitted while the assertion is active.** Planned upgrades and
rollbacks use an explicit maintenance interval:

1. The authorized assertion-policy manager deactivates the configuration lock and
   confirms the deactivation has taken effect. If a transaction-shape assertion
   blocks the migration's delegatecall, deliberately disable or adjust that policy
   too. Removing only the config lock does not bypass another active assertion.
2. The Safe owners authorize and execute the reviewed migration. The on-chain
   Credible Safe Guard can remain installed; its credibility rules still apply.
3. Verify the resulting singleton code, storage layout, and Safe configuration.
   Reactivate the same configuration assertion, restore
   the other protections, and confirm ordinary owner execution remains possible.

Rollback repeats the same process with the old implementation. The assertion prevents
changes within protected transactions; it does not certify the implementation already
installed when protection starts, including changes made during maintenance.
Disabled assertions offer no protection during maintenance; keep the interval
controlled and short. No module upgrade authority or delegatecall exception is added.

Owner/threshold behavior is unchanged: the current assertion accepts approved
owner-set hashes and thresholds at or above a minimum, rather than freezing every
owner or threshold change.

Run the consumer regressions with:

```sh
RUST_MIN_STACK=16777216 FOUNDRY_PROFILE=safe-singleton-pcl pcl test -vv
```

They use real Safe 1.4.1 and 1.5.0 singletons and a real proxy, Credible Registry,
and Credible Safe Guard. They verify persistent and transient replacement rejection,
unchanged nonce on rejection, and real version upgrade/rollback only with the
config assertion absent. They re-arm identical assertion code and configuration after
each migration and check ordinary owner execution. The writer is test-only,
not an approved production migration helper. Omitting `cl.assertion` models the
disabled interval; it does not exercise the external assertion-management API or
activation/deactivation propagation. Transaction-shape assertions are not installed
in this maintenance fixture. The library also tests the supported 1.3.0–1.5.0
proxy matrix and preservation of the module-pagination policy.

PCL 1.9.0's function-trigger harness rejects the proxy's two invocations with
`Expected 1 assertion to be executed, but 2 were executed` before reporting the
assertion result. Real-proxy function-trigger validation remains limited by that
harness; replacing the proxy runtime is not equivalent evidence. An upgrade with
all protections active is intentionally rejected, not a supported maintenance path.
