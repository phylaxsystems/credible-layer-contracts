# Historical investigation: registry-read failure and Safe recovery

This records an investigation against registry revision
`8804c9ece0b9ed2580fee85eaaf8b17dafc1de71`. Its results and policy options describe that snapshot,
not a fresh validation of the current guard or deployment approval. Use the
[current Safe guide](SAFE_GUARD.md) for admission, installation, removal and recovery.

The current guard rejects direct Safe self-calls enabling modules or setting a self fallback
handler **before** the credibility gate; those restrictions never fail open. References below
to "all" or "arbitrary" owner transactions describe the historical broad fail-open policy and
must not be read as overriding those restrictions. No recovery-only replacement was implemented.

## Recommendation

Retain the existing behavior until a recovery-only replacement is designed and approved.
Do not simply turn every unreadable registry response into a revert: Safe checks its
transaction guard before an owner-signed `setGuard` call, so that change can also block
removing the failing guard. A failed first registry read prevents evaluating builder
staleness; waiting past the stale-builder threshold does not fix that failure.

For a future guard version, prefer a narrowly specified recovery path over allowing
arbitrary owner transactions on registry failure. One candidate is an authenticated
Safe self-CALL with zero value and exactly the canonical `setGuard(address)` calldata.
It must not admit delegatecalls, batches, trailing data or a call to another Safe.
Removing the guard still removes protection: this is an explicit owner recovery
authority, not continued enforcement. Validate this policy against every supported
Safe version and the separately enforced configuration/action assertions before
adoption. No such replacement is implemented by this review.

## Observed behavior at the investigated revision

`CredibleSafeGuard` uses two bounded staticcalls, each capped at 50,000 gas. A revert,
out-of-gas call, missing code, malformed length or noncanonical boolean makes the
relevant read unavailable. A future last-marked block also activates fail-open.
In that state **all owner-authorized transactions**, not just recovery, are allowed.
Safe owner signatures remain necessary. Module execution is a separate path: a
transaction guard does not govern it, and installing an emergency module changes
the trust model rather than fixing the owner path automatically.

The current `CredibleRegistry` read functions are simple storage reads; they have no
external calls or administrator-controlled revert switch. The guard's registry address
is immutable. Persistent unreadability is therefore not an ordinary builder outage.
Relevant risks include an incorrect or incompatible deployment, an unexpected registry
implementation, future EVM gas repricing, or insufficient gas reaching the probe.
An RPC outage alone cannot make an EVM staticcall revert. On-chain code availability
must not be equated with an off-chain RPC endpoint's health.

Deployment validation rejects missing code and malformed responses at deployment
time. It does not prove future gas sufficiency or authenticate all future execution
contexts. Nor does well-formed output prove the target has the intended semantics.

## Options

| Policy | Protection during read failure | Recovery consequence |
| --- | --- | --- |
| Current broad fail-open | Arbitrary owner transactions allowed | Owners can remove/replace the guard |
| Unconditional fail-closed | Blocks owner transactions | Also blocks owner-path removal while failure persists |
| Recovery-only fail-open | Blocks ordinary owner transactions | Explicit narrow removal/replacement path; policy and implementation review required |
| Preconfigured recovery module | Depends on module authorization and module guards | Independent authority; cannot assume one exists or remains usable |

This issue is separate from the intentional zero-gas-price simulation exception and
from the builder-staleness threshold. Neither is changed by this recommendation.

## Historical validation

The equivalent test command after the directory migration is shown below. The counts and
temporary checks that follow are the recorded investigation results, not new results for this PR:

```sh
FOUNDRY_PROFILE=safe-guard forge test \
  --match-path test/ethereum/integrations/safe/CredibleSafeGuardSafeIntegration.t.sol --summary
```

Result: **64 passed**, 16 on each real Safe singleton/proxy version 1.3.0, 1.4.0,
1.4.1 and 1.5.0. These include owner-signed guard removal on reverting/malformed
registry reads, blocked removal while the builder is live in an unmarked block,
and successful removal after the stale threshold.

Two additional temporary research checks passed and were removed after investigation:

- With a real Safe 1.5.0 proxy and a research-only fail-closed comparator guard,
  an owner-signed guard removal still reverted after advancing 1,000 blocks while
  the first registry read persistently reverted. The guard remained installed.
- With the current production registry implementation and current guard, a valid
  owner-signed counter increment in a live unmarked block was attempted at **1,081
  outer CALL gas limits**, 12,000 through 120,000 inclusive in steps of 100.
  The transaction gas price was 1 gwei, refunds and `safeTxGas` were zero, accounts
  were cooled and state restored between attempts. None succeeded or changed the
  counter. Marking the block made the same transaction succeed at 120,000 gas.

The gas sweep is bounded evidence, **not proof of absence of a gas-induced bypass**.
It does not cover every gas limit, warm-slot combination, signature type, Safe
version, refund setting, target cost or adversarial registry. The earlier external
Lighter scan was not accessible during this investigation and is not claimed as
independently reproduced. Reproductions are attached to the review handoff.

## Follow-up decision and evidence needed

Before changing behavior, choose who may recover and whether removing or replacing
the guard is permitted during registry failure. Review this with the protocol's
assertion-removal timelock and configuration lock: an on-chain permission does not
guarantee credible builders will accept the recovery transaction. Specify expected
behavior on non-credible blocks as well.

A future implementation needs negative tests for disguised recovery calls, exact
calldata/value/operation constraints, real signed Safe recovery, active assertion
interaction, and a wider gas matrix. Keep the existing broad behavior until that
policy is reviewed; do not claim that deployment preflight alone closes the tradeoff.
