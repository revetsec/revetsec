# Coordinate delegated refresh

Run `mvn -f examples/delegated-refresh/pom.xml clean verify` from the repository root after [installing core and both kits](../README.md#build-with-maven). The tests compare independent views of the memory store and a single-host file store. The latter needs a private local filesystem with process locks, atomic moves and file and directory synchronization. Use disposable data. Do not use a shared network mount.

## Own a grant once

Configure `com.revetsec.oidc.DelegatedRefreshCoordinator` with one OAuth or OIDC client, a store, a storage sealer, fixed request options and a unique policy ID. Share that instance across requests within its policy. Include the resource again on refresh. Treat the authenticated session, account generation and policy as separate from the family ID.

```java
var coordinator = DelegatedRefreshCoordinator.withOAuthClient(client)
  .store(families).policyId("tenant-a/web/v1")
  .stateSealer(sealer).requestOptions(options).build();
var seed = coordinator.prepareSeedResult(id, accountGeneration, tokens);
if (seed instanceof DelegatedRefreshSeedResult.Prepared prepared) {
  var status = loginTransaction.compareAndSet(prepared.getChange(), remaining);
  if (status == DelegatedRefreshStore.ChangeStatus.APPLIED) {
    releaseSessionIfCurrent();
  }
}
```

Here the application supplies the login transaction, its remaining budget and the final session check. Insert under a never-reused ID only while the account is current, together with local login publication. A different policy or user needs a fresh grant. Stop direct writers before adoption.

## Handle a competing worker

Pass the last observed credential generation to `getAccessTokenResult`. Only `Ready` supplies a token. Check authorization before using it. A busy worker returns `InProgress`. Re-read after its delay within the caller's budget. A submitted credential may already be spent even if the worker vanishes. Never reclaim an uncertain submission by timeout. If an OIDC refresh returned an unverified replacement, repair the verification problem first. Only a result carrying a resumable revision permits a separate, explicitly authorized `resumeResult` call. That operation can send the stored replacement to the provider for one further refresh. Never submit the predecessor or start a retry loop. A second verification failure closes the family.

Renew idle sealed layers by exact revision using `resealResult` before their earliest expiry. Budget for protected keys, session references and rotated credentials within the sealer's 16,384-character maximum. An oversized successor after rotation is a recovery problem. Do not reuse the predecessor.

## Close and reconcile

Atomically invalidate the local session, close the exact family and enqueue cleanup. Store implementations also honor `Change.isClosingFamily()` when the coordinator closes a family. Use separate cleanup authority and reconcile indeterminate outcomes before releasing a receipt. Never restore a closed row to service. See [migration and rollback](../../docs/migration-1.3.0.md).

The child JVMs share a counting loopback provider. The tests stop an owner before a send and after provider success but before publishing the replacement. The second worker never submits the same credential again. These are process-exit checks on one host. They cannot establish durability across power loss.

Treat `PUBLISHED` as a protected successor awaiting a lifetime check. Only a conditional transition to `READY` permits reuse. A worker may repeat that check without contacting the provider. See [operating a refresh family](../../docs/oauth-client.md#operate-a-refresh-family) for refusal, uncertainty, policy changes and the single lifetime recovery allowance.

Under the same lock as closure, retain the exact admitted source snapshot and an isolated, unclaimed revocation job. If a late write arrives, call `change.cleanupForClosedSource(source)` only for a tombstone that directly succeeded that snapshot. Replace the waiting job only if that method returns a sealed cleanup snapshot. Return `CLEANUP_QUEUED` without reopening the family. A different writer, a claimed job or any ambiguity requires reconciliation. Never infer a logout from an ordinary conflict.

Use the original registration to claim the job once. Only a definitely pre-send `UNAVAILABLE` can release the reservation. Keep a lost reply fenced, record the disposition and reconcile against the provider. An accepted request does not certify that a credential was active or is now unusable.
