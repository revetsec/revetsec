# OAuth tokens for SCIM provisioning clients

A provisioning service such as Microsoft Entra ID or Okta creates, changes and removes users in your application over SCIM. It has to authenticate. Many of these services can get an access token from your application with a client ID and a client secret, instead of sending one fixed token forever. In OAuth this is the `client_credentials` grant: a machine gets a token for itself, and no user takes part.

Revetsec's issuer can serve this grant next to browser sign-in, or alone. This guide shows the whole setup. The [issuer guide](oauth-server-application-contracts.md) explains stores, keys and startup, which are the same for every issuer.

This guide follows the published documentation of the services. The setup has not been tested with Microsoft Entra ID or Okta. Try your own connection before you offer it to customers.

## Build the issuer

```java
static final String SCIM = "https://api.example.com/scim/v2";

// Build one issuer at startup and share it between all requests.
OAuthAuthorizationServer issuer = OAuthAuthorizationServer.withIssuer("https://api.example.com")
    .tokenEndpoint(URI.create("https://api.example.com/oauth/token"))
    .jwksEndpoint(URI.create("https://api.example.com/oauth/jwks"))
    .clientRepository(connections::registrationFor)
    .clientCredentialsResources(Map.of(SCIM, Set.of("scim")))
    .store(store)
    .signingKeys(signingKeys)
    .stateSealer(stateSealer)
    .build();
```

For a new store, call `issuer.initializeFreshIssuer()` once before the first request. Without it, every request fails with `STORE_CORRUPT`. Never call it for a store that was already in use, [also not after a restore](oauth-server-application-contracts.md#initialize-and-maintain-an-admitted-namespace).

`clientCredentialsResources` turns the grant on and names what machines can reach: the resource, here the base URL of your SCIM service, and its scopes. This issuer serves machines only, so it has no authorization endpoint, no grant policy and no `resources(...)` map. If users also sign in through your issuer, set those three as before and add `clientCredentialsResources`. List a resource in both maps only when you also declare it in `sharedResources`. Keep provisioning routes machine-only with `validateClientAccessTokenResult`.

Your token route stays as it is. Pass the method, query, body and headers to `tokenResult(...)`, through the Servlet or Soklet helper if you use one, and write the response.

## Register each customer

Give every customer connection its own client ID and secret. The client ID then tells you which customer is calling.

```java
Optional<OAuthServerClientRegistration> registrationFor(String clientId, Duration remainingTime) {
  // Returning no registration refuses the client and every token that it already has.
  return findEnabled(clientId).map(connection -> OAuthServerClientRegistration.withClientId(connection.clientId())
      .authentication(OAuthServerClientAuthentication.fromClientSecretVerifier(this::secretMatches))
      .authorizationCodePermitted(false)
      .clientCredentialsPermitted(true)
      .allowedScopesByResource(Map.of(SCIM, Set.of("scim")))
      .configurationVersion(connection.version())
      .build());
}

Boolean secretMatches(String clientId, byte[] presentedSecret, Duration remainingTime) {
  byte[] digest = sha256(presentedSecret);
  boolean matches = false; // Check every secret. Do not stop at the first match.
  for (StoredSecret secret : secrets(clientId))
    matches |= MessageDigest.isEqual(secret.sha256(), digest) & clock.instant().isBefore(secret.expiresAt());
  return matches;
}
```

- Generate client IDs and secrets yourself, and never let a customer choose one. Use at least 16 random bytes for an ID and 32 for a secret, written as Base64url. Those characters need no escaping, so it does not matter how a service encodes them.
- Store only the SHA-256 digest of a secret and show the secret once. A secret of 32 random bytes cannot be guessed, so a slow password hash would only cost time.
- Give each secret an expiry date. For apps in its gallery, Microsoft requires one after one to three years, and documentation that tells customers how to rotate it.
- Limit the rate of token requests by client and by address before they reach the issuer.
- A service that can sign its requests with a private key needs no secret. Use [its key](oauth-server-application-contracts.md#authenticate-clients-with-their-own-key) as its authentication.

The registration names exactly one resource. Provisioning services do not say which resource they want.

## Protect the SCIM routes

Check the token before you parse any SCIM.

```java
int authorize(List<String> authorizationHeaders, String tenantInPath) {
  if (!(BearerToken.fromAuthorizationHeaderValuesResult(authorizationHeaders) instanceof BearerTokenResult.Present bearer))
    return 401;
  if (!(issuer.validateClientAccessTokenResult(bearer.getToken(), SCIM) instanceof OAuthIssuerClientAccessTokenResult.Succeeded caller))
    return 401;
  if (!caller.getScopes().contains("scim"))
    return 403;
  // The client ID is the only source of the tenant. A tenant in the URL is something to compare with it.
  return connections.tenantOf(caller.getClientId()).equals(tenantInPath) ? 200 : 403;
}
```

`validateClientAccessTokenResult` verifies the signature, looks up the stored token and then asks your repository for the client. It accepts only tokens that a machine got for itself, so a user's token cannot be used here. `validateAccessTokenResult` in the same way refuses a machine's token. The result has a client ID but no user.

Send a `WWW-Authenticate` header with a 401 or 403. `BearerChallenge` builds it. The `Rejected` result has the error for it in `getBearerError()`; leave the error out if the request had no token.

If the store, your repository or the signing keys are unavailable, the method throws an `OAuthServerException`. Answer 503. A 401 would tell the service that its token is bad.

Revetsec caches no answer, so plan for the number of requests that the services send. For apps in its gallery, Microsoft asks for at least 25 requests per second for each tenant. Test that load with your own store. Without conflicts, these are the calls:

| Operation | Store | Your client repository | Your secret verifier | Your key provider |
| --- | --- | --- | --- | --- |
| Check a token | 6 reads, 1 commit that changes nothing | 1 | 0 | 2 |
| Answer an introspection request | The same | 2 | 1 | 2 |
| Issue a token | 7 reads, 1 commit | 1 | 1 | 2 |

### A SCIM service in another process

A service that has no access to the issuer's store has two options:

| Option | When a cut-off takes effect |
| --- | --- |
| Call your introspection endpoint, for example with Revetsec's `TokenIntrospectionClient`. | With the next request. The endpoint runs the same checks as `validateClientAccessTokenResult`. |
| Verify the JWT with `JwtAccessTokenValidator`. | When the token expires. The service sees neither a revoked token nor a removed customer. |

For the first option, set `introspectionEndpoint(...)` on the issuer and route that endpoint to `introspectionResult(...)`. Give the service its own registration with the SCIM resource in `introspectionResources`. If that set names only one resource of your issuer, the request needs no `resource` parameter. If it names several, the request must say which one it means.

With the second option, choose the shortest `clientAccessTokenLifetime` that your services accept. Check that `sub` equals `client_id` if the service could also receive tokens of users.

## What to tell your customer

| Field | Value |
| --- | --- |
| Tenant URL or SCIM base URL | The base URL of your SCIM service for this customer |
| Token endpoint | The exact `tokenEndpoint`, with nothing added such as `?scope=` |
| Client ID and client secret | The pair for this customer |
| Scope | Leave it empty |

Where a service asks how to send the client credentials, both the header and the request body work. Do not choose an option that sends them in both: such a request is refused, because OAuth allows only one way per request. In Microsoft Entra ID this setting has the values Header, Body and Both. Choose Header or Body.

An empty scope gives the client every scope of its registration. A customer can also type scopes, such as `scim`. Each must be one of the registration, in the same letter case and with one space between two. An empty field is better: a scope that you add later then needs no change by the customer.

## Token lifetime

A client token lasts 90 minutes by default. `clientAccessTokenLifetime` accepts 5 minutes to 6 hours and does not affect the tokens of users.

For apps in its gallery, Microsoft requires [a lifetime between 60 minutes and 6 hours](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/app-gallery-user-provisioning-requirements). Do not set exactly 60 minutes: expiry is a whole second, so `expires_in` would usually be 3599.

There is no refresh token. The service asks for another access token when it needs one.

A signing key must stay published until the last token that it signed has expired. With longer tokens a key needs a [later retirement time](oauth-server-key-lifecycle.md).

## Rotate secrets and cut a customer off

| Event | What you do | What happens |
| --- | --- | --- |
| Planned rotation | Add a second secret. Delete the first when the customer has switched. Keep `configurationVersion`. | Both secrets work in between. Tokens keep working. |
| A secret expires | Nothing. Your verifier returns false. | There are no new tokens. Tokens that were already issued work until they expire. |
| A secret leaks | Delete it and change `configurationVersion`. | The next use of every token of this client is refused. |
| The customer leaves | Return no registration, or one without `clientCredentialsPermitted`. | New requests and the next use of every token are refused. |
| You connect the customer again | Use a new `configurationVersion`. | Tokens from before stay refused. |
| You remove a scope | Change the registration or `clientCredentialsResources`. | Tokens with that scope are refused. |
| You add a scope | Change both. | Tokens keep working. New tokens have the scope if the customer left the scope field empty. Otherwise the customer must add it there. |
| You restore the store from a backup | Follow the [recovery procedure](oauth-server-application-contracts.md#manage-storage-and-recovery) and call `revokeAllGrants()`. | All tokens of users and machines are refused. |

**Deleting a leaked secret is not enough.** Whoever has it may already hold a token, and that token works until it expires. The new `configurationVersion` is what ends it. The issuer only compares the version for equality, so use a value that you never used before.

**A changed registration suspends tokens.** The issuer compares each token with the registration as it is now. If you restore what you removed, or go back to an old version, the tokens from before work again until they expire.

Do not cache registrations, or accept that every cut-off is delayed by the age of your cache.

If you set `revocationEndpoint(...)`, a client can also give up one of its tokens there. This ends only that token. It is not a way to cut a client off, because the client still has its secret.

## Stored tokens

Each token request stores one record until the token has expired, plus a small margin. A service that asks for a new token for every SCIM call therefore creates many records. Delete expired records regularly, as your [store](oauth-server-application-contracts.md#implement-authoritative-storage) does for the other kinds.

The issuer stores the client ID, the scopes and the resource with the token. A registration that is too long for `maximumStoreRecordBytes` is refused with `CONFIGURATION_INVALID` before anything is written.

## Find out why a connection fails

The client gets a short standard error. Your `OAuthServerObserver`, or `getReason()` of the result or the exception, has the reason. `STORE_CORRUPT` and `SERVICE_UNAVAILABLE` are exceptions. Answer them with 503.

| Operation and reason | Likely cause |
| --- | --- |
| `TOKEN`, `MALFORMED_REQUEST` | The service sends the credentials in the header and the body, even if the field in the body is empty. Or it sends a parameter of another grant, or a body that is not a form, such as JSON. Or the customer added `?scope=` to the token endpoint. |
| `TOKEN`, `UNKNOWN_CLIENT` | The client ID was mistyped, or you disabled the connection. |
| `TOKEN`, `INVALID_CLIENT` | The secret is wrong, expired or deleted. |
| `TOKEN`, `UNAUTHORIZED_CLIENT` | The registration does not have `clientCredentialsPermitted`. |
| `TOKEN`, `INVALID_SCOPE` | The customer typed a scope that the registration or the issuer does not allow. A comma, another letter case or a space at the end also counts. If the field is empty, the registration and `clientCredentialsResources` have no scope in common. |
| `TOKEN`, `INVALID_RESOURCE` | The issuer does not offer the resource of the registration, or the service sends another `resource`. Compare the spelling with `clientCredentialsResources`. A slash at the end makes a difference. |
| `TOKEN`, `UNSUPPORTED_GRANT_TYPE` | `clientCredentialsResources` is not set, or the service uses another grant. |
| `TOKEN`, `STORE_CORRUPT` | `initializeFreshIssuer()` was never called for this store, or the state sealer has no key that opens the stored records. |
| `TOKEN`, `SERVICE_UNAVAILABLE` | Your client repository, secret verifier or key provider failed. Or the signing key was [published too recently or retires too early](oauth-server-key-lifecycle.md) for a token with this lifetime. |
| `CLIENT_ACCESS_TOKEN_VALIDATION`, `TOKEN_REVOKED` | The token is forged, expired, revoked or a user's token, or the registration changed after it was issued. |

## Other clients

Any registered machine can use this grant in the same way, for example a nightly job or another of your services. Use a separate resource and separate scopes for each API, so that a token for one of them is useless at another.

A server for the Model Context Protocol (MCP) uses one resource for all its callers. Use [explicit sharing](oauth-server-application-contracts.md#share-a-resource-between-users-and-machines) and `validateCallerResult` on mixed routes. Give each kind its own permissions and session keys.
