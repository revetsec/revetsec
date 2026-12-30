# Account suspension across two tenants

Run `mvn -f examples/pom.xml -pl account-lifecycle -am clean verify` from the repository root after [installing both kits](../README.md#build-with-maven). The tests run `LifecycleDemo.main` with an isolated loopback issuer and disposable keys. All SCIM requests go through the application's handler. The test kit is test-only.

Each provisioning credential selects one tenant. The directory applies versioned changes and never uses a global user name for identity. A session is published only after checking the online user result and the captured account generation. Keep machine permissions, human access and issuer grant handles separate.

Suspension advances the generation, ends local sessions, closes delegated families and records cleanup. Recheck the generation at admission and publication. A worker revokes exact issuer grants outside the account transaction. A missing receipt requires reconciliation. Reactivation cannot restore an old login or family.

This example keeps the authority and issuer in memory. The tests simulate restarting a worker against checkpointed state. A deployment needs shared transactional state, durable receipts, independent protection of grant handles and monitoring for incomplete work. An offline JWT consumer can continue to accept a token until expiry.

For shutdown, close admission, drain in-flight callbacks and stop workers after saving their receipts. Preserve inactive generations, closed families and pending work when restarting. Reconcile in-flight entries against the issuer before any retry. The disposable demo drains its queue before closing the local issuer.

## Recover a worker

Stop the old worker before calling `reconcile(job)`. The example checks the local generation, then calls the original issuer's `revokeGrant` for the exact handle. The issuer conditionally ends the grant or confirms its absence against current state. Only that outcome permits a confirmed receipt. An unavailable authority leaves work outstanding and blocks reactivation. Checking a single access token cannot establish the grant's state. Use a provider-specific reconciliation procedure for remote authorities.
