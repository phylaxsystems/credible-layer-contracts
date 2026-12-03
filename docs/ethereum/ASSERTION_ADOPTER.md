# Assertion adopter

Credible Layer assertions must be attached to a contract whose ownership can be verified.
That contract is the **assertion adopter**. The implementation in this repository is named
`AssertionAdapter`: assertions are attached to the adopter, and whenever the adopter is called
anywhere in a transaction's call frame, its assertions run.

This lets protocols with hooks add assertions without changing their upstream contracts. Deploy an
adopter owned by the protocol manager, authorize the protocol's hook to call it, and have that hook
call `check(...)`.

Use `check(true)` to require Credible-block inclusion. Use `check(false)` when enforcement should be
optional and Credible inclusion is only preferred; the adopter call still runs its assertions when
the transaction is handled by a Credible builder.

## Test

```sh
forge test --match-path test/ethereum/integrations/AssertionAdapter.t.sol
FOUNDRY_PROFILE=assertion-adapter-pcl pcl test
```
