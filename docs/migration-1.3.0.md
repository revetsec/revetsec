# Upgrade from 1.2.0 to 1.3.0

Upgrade core and the test and store kits together. Explicitly choose core 1.3.0 with each existing 1.2.0 HTTP adapter. Preserve the issuer namespace, signing keys, sealers and existing storage. No blanket reset is needed. Check exhaustive switches for new error and observer constants. Rehearse rollback with a copy of retained records before changing policy.

**Wire change even with DPoP off.** At authorization an explicit `dpop_jkt` and on a token POST an explicit `DPoP` header now produce `invalid_request` while issuer support is disabled. Version 1.2.0 ignored these inputs. Remove accidental signals or enable compatible issuer nodes first. Ordinary bearer requests keep their original defaults.

With DPoP on or off, a `dpop_jkt` form field on token (including refresh), revocation or introspection requests now produces `invalid_request`. Version 1.2.0 ignored the field and would revoke an otherwise eligible token. Remove the field from these forms before upgrading.

## Share an audience deliberately

1. Inventory client IDs and user subjects under the same issuer and resource. A user subject equal to its own client ID becomes ambiguous when a machine can use that resource. Stop issuing these combinations through **every** grant path, including rotation and assertions. Account for work already in flight.
2. Drain conflicting access tokens through expiry, clock allowance and any cached admission. Include offline validators. If the population cannot be established, use a fresh audience or pause issuance through the drain.
3. Name the exact overlap of the two resource maps in `sharedResources`. Keep separate scope limits and caller-kind partitions for local permissions, quotas, sessions and caches. A colliding existing grant ends on code redemption or refresh. A new colliding application decision is an error.
4. To remove sharing, stop new issuance for the outgoing kind and drain those tokens first. Restore single-kind validation and remove the corresponding map entry and overlap declaration together.

## Enable proof of possession

- **Read first.** Deploy 1.3.0 readers to every issuer, resource service, store maintenance and recovery job. Unbound inner records keep their prior representation. Bound inner records use version 2. Keep the existing outer record and associated data. Test maximum sizes including code activation before changing writers.
- **Preserve the request.** At the trusted edge keep the original public method, authority and raw path. Pass all header values. Reject duplicate credentials, mixed schemes and unsupported algorithms. Configure public origins without path prefixes. Apply atomic replay protection across nodes, including restarts. A refusal cannot fall back to bearer.
- **Roll out by registration.** Configure the issuer policy, then enable proof requirements on selected registrations. Run a fresh authorization for each public refresh family that needs binding. An old unbound family cannot be upgraded at this issuer. Switch the application only after saving the new family. Stop unbound issuance and drain bearer tokens before requiring proof on that API.
- **Keep key roles separate.** Client authentication and possession use independent keys. Persist the sealed possession key with a trusted mode or record version, tokens and session reference. Use a distinct context per grant. Never infer an unbound family from a missing key. Restore the original key or require sign-in again.
- **Allow for browser state.** New proof-bound pending formats 3 and 4 need room for the sealed key. Keep the prior sealer through the maximum callback lifetime. Test the actual cookie size or use a pending store. A legacy pending login without a key can complete on an enabled client with a new key. A disabled client cannot finish a keyed login. Route bound work to an enabled client or restart login.
- **Handle external issuers separately.** A public direct client rejects keyless refresh by default. Set `allowDpopUpgrade(true)` only on a known unbound grant when a trusted external provider permits it. Keep the new key even if the refresh string is unchanged. Never use this option for a lost key or coordinated family.

See the [client guide](oauth-client.md) and [issuer guide](oauth-server-application-contracts.md). The issuer remains an OAuth issuer. It does not issue OpenID Connect ID tokens or provide authentication evidence for step-up.

## Move to coordinated refresh

Choose one writer protocol per rotating credential. Stop direct writers and drain in-flight operations before seeding. If the latest state is uncertain, obtain a fresh grant. Use a new, never-reused family ID for every login and every policy change. Make account generation, login publication, closure and cleanup eligibility authoritative in the same transaction as their corresponding conditional family changes.

Bind the policy to tenant, registration, client mode, resource and scope ceiling. Repeat the resource on refresh. Budget for each layer of sealed data and renew idle families before the first layer expires. Test both normal and largest replacement responses. An unknown submission or failed publication never permits retrying the old credential. Only an explicit verification hold can be resumed at its current revision. After repair, authorize that action separately. It can request a new refresh using the stored replacement. See [the store pilots](../examples/delegated-refresh/README.md).

### Plan policy and credential changes

Pin the client authentication method, proof mode, request options, OIDC checks and minimum remaining lifetime across workers. A policy mismatch requires a new family. Drain or isolate workers on the old policy and keep its keys available for cleanup. Verify the replacement configuration on a fresh grant before starting workers. Even a temporary `invalid_client` puts a refreshing family on terminal hold. HTTP 429, server failures and timeouts after possible submission can leave the previous credential spent. Follow the [outcome table](oauth-client.md#operate-a-refresh-family) before resuming traffic.

## Roll back in stages

Pause new client adoption. Withhold refresh permission through `OAuthGrantPolicy` during code redemption, including outstanding codes. This also pauses new bearer refresh families. Preserve the existing checks for the refresh grant. Drain or fence in-flight decisions.

Keep a configured group serving bound grants and API calls. Route revocations to 1.3.0 nodes while bound grants remain. A 1.2.0 node can return HTTP 200 for revocation of a proof-bound access token while leaving it active. Maintain replay protection, keys, revocation, authoritative status, cleanup and dual readers. Clearing the issuer policy everywhere disables online proof validation. Never strip `cnf`, erase a binding or restore a stale credential. Keep the newer readers until every live, retained, revoked and recoverable incompatible record has drained or is isolated. A database restore must also preserve fences, one-use operations and closed families.
