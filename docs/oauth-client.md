# OAuth client guide

The OAuth client supports authorization code with PKCE S256, device authorization, client credentials, the JWT bearer grant, token exchange, refresh and revocation. The client returns credentials. Use [`OidcClient`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcClient.html) for OpenID Connect identity validation.

## Browser authorization

Build one client per configured issuer and client ID. Configure the exact registered callback URI at startup. For more than one authorization server, use distinct callback routes, or require the RFC 9207 `iss` parameter with `issuerParameterPolicy(`[`IssuerParameterPolicy`](https://javadoc.revetsec.com/com/revetsec/oauth/IssuerParameterPolicy.html)`.REQUIRED)`. Never derive the callback URI from `Host`, forwarded headers or callback parameters.

```java
var callback = URI.create("https://app.example/oauth/google/callback");
// Share this thread-safe client across requests.
var client = OAuthClient.withIssuer("https://accounts.google.com")
  .clientId(clientId)
  .clientAuthentication(ClientAuthentication.fromClientSecretBasic(clientSecret))
  .redirectUri(callback)
  .build();

var begin = client.beginAuthorization(
  AuthorizationRequestOptions.builder()
    .scopes(Set.of("openid", "email"))
    .applicationData(Map.of("returnTo", checkedReturnTo))
    .build());
var sealed = begin.getPendingAuthorization().toSealedForm(sealer, "google");
// Set the pending cookie, then redirect the browser to begin.getAuthorizationUri().
```

The `checkedReturnTo` value must come from an application allowlist, for example [`Set`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/util/Set.html)`.of("/account", "/dashboard")`. Check it before saving it and again after completion. A value such as `https://attacker.example/` must fail both checks. Authenticated application data is still untrusted as a redirect destination.

Use one stable, application-chosen `__Host-` cookie name per provider for the simple flow. A later login in another tab replaces that provider's cookie, so the earlier tab fails the state check. Optional same-provider concurrency may use at most three per-flow cookies; `begin.getPerFlowCookieName()` and `response.getPerFlowCookieName()` derive matching names. The suffix selects a cookie and provides no authentication.

The application sets and clears cookies. Set `Secure`, `HttpOnly`, `Path=/`, no `Domain`, and `SameSite=Lax` for query callbacks. Form-post callbacks need `SameSite=None; Secure`. Keep Max-Age no longer than the pending lifetime and the whole `Set-Cookie` field within 4,096 bytes. Clear the pending cookie on every callback, including failures. Keep sealing keys separate by application and environment and rotate them as described in [SECURITY.md](../SECURITY.md).

At the callback, parse the query or UTF-8 form body with [`AuthorizationResponse`](https://javadoc.revetsec.com/com/revetsec/oauth/AuthorizationResponse.html). Pass the cookie through [`PendingAuthorizationSource`](https://javadoc.revetsec.com/com/revetsec/oauth/PendingAuthorizationSource.html)`.fromSealedForm(sealedCookie, sealer, "google")`. Parse with [`AuthorizationResponse`](https://javadoc.revetsec.com/com/revetsec/oauth/AuthorizationResponse.html)`.fromQueryStringResult` or `fromFormBodyResult`, release the callback only from [`AuthorizationResponseParseResult.Succeeded`](https://javadoc.revetsec.com/com/revetsec/oauth/AuthorizationResponseParseResult.Succeeded.html), then call `completeAuthorizationResult(response, source, callback)` with the fixed URI from trusted route configuration. It validates local state, browser binding, delivery mode, route and issuer before discovery or token I/O. Only [`AuthorizationCompletionResult.Succeeded`](https://javadoc.revetsec.com/com/revetsec/oauth/AuthorizationCompletionResult.Succeeded.html)`.getTokens()` releases a token response. Its `getApplicationData()` contains the authenticated `returnTo` from this completed browser flow. It is empty for client-credentials and refresh calls. On a bound provider error, `Denied.getApplicationData()` and `RejectedAuthorizationError.getApplicationData()` return the same saved values, so the application can resume the original screen after cancellation.

## Handle a browser login start

`OAuthClient.beginAuthorizationResult()` and `OidcClient.beginAuthenticationResult()` return the same `AuthorizationStartResult`. Each has an overload for per-request options. Discovery and any required PAR exchange run within that one call.

| Outcome | Application handling |
| --- | --- |
| `Prepared` | Call `getRedirect()`, save or seal its pending state, then send the browser to its authorization URI. |
| `RejectedEndpoint` | A PAR endpoint rejected the request. Read the fixed `getError()` and HTTP `getStatus()` for diagnostics. |
| `Unavailable` | A dependency was unavailable, the request was interrupted, the operation deadline elapsed, or the pending authorization or pushed reference expired before the redirect was ready. A failed application clock read returns `CLOCK_UNAVAILABLE`. A provider-supplied `getRetryAfter()` can guide when to offer a fresh login. |
| `Rejected` | Inspect `getReason()` for metadata, configuration or protocol validation failures, including an unsupported signup prompt. |

Fixed authorization endpoint parameters may carry provider routing values such as `tenant`. Login starts reject names reserved by the protocol and names supplied in per-request additional parameters, including collisions with an implicit default. Direct query-mode login also accepts one fixed `response_mode=query`. Accepted fixed parameters retain their original encoding.

A start can fail after the provider has received a push. A new attempt generates fresh state, PKCE and, for OIDC, a fresh nonce. The existing `beginAuthorization()` and `beginAuthentication()` methods remain available for callers that handle failures as exceptions. For an OIDC signup button, see [provider-hosted signup](oidc-flow-assurance.md#provider-hosted-signup).

## Pushed authorization requests

Both `OAuthClient.beginAuthorization()` and `OidcClient.beginAuthentication()` support RFC 9126. When discovery advertises `require_pushed_authorization_requests: true`, these methods submit the authorization parameters to the advertised `pushed_authorization_request_endpoint`. For a client registered to use PAR on a server where PAR is optional, set `.requirePushedAuthorizationRequests(true)` on the client builder. An optional endpoint alone keeps the default direct browser flow. With manual metadata, set `.pushedAuthorizationRequestEndpoint(uri)` and, when applicable, `.requirePushedAuthorizationRequests(true)` on the metadata builder.

The client pushes form parameters for authorization-code flows using its configured token endpoint authentication method. PKCE, state, OIDC nonce, repeated resources, and per-request options travel in its form body. The client accepts a 201 JSON response with an absolute ASCII `request_uri` of up to 8,192 characters and a positive whole-number `expires_in` in seconds. The authorization redirect adds only `client_id` and the opaque `request_uri` to the provider’s browser endpoint. Send the browser there promptly. The provider’s `expires_in` limits redemption of that reference. The client measures its remaining lifetime conservatively from submission and rejects a reference that expires before the redirect is ready. The pending record keeps its own lifetime for completing the callback after login. A missing required endpoint, transport failure, rejection, or malformed success ends the attempt. [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html)

For `private_key_jwt`, the default assertion uses the issuer identifier as its sole audience and `client-authentication+jwt` as its type. The explicit legacy endpoint-audience registration mode uses the actual POST endpoint. [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html#section-5)

After storing pending state or doing other work, call `redirect.getRemainingPushedRequestUriLifetime()` immediately before sending the redirect. It returns a newly measured duration for a pushed request and an empty optional for a direct request. If the duration is zero, discard the pending attempt and start a new authorization. Once the provider redeems the reference, the browser may complete login within the separate pending authorization lifetime.

## Replay and a shared store

The callback checks application time before opening pending state and again before using it. When the callback is routed to another node, its opening clock may be up to five seconds behind the creation timestamp. Both readings must precede expiry. A larger creation-time discrepancy or a backward step between the callback’s own readings reports `CLOCK_UNAVAILABLE`. If the failure occurs after a single-use record was consumed, start a fresh authorization.

A sealed cookie has no atomic replay memory. Two concurrent callbacks with the same valid cookie may each send a code-exchange POST, even if the application clears the cookie in its response. The authorization server should reject reuse of the same code, but cookie clearing alone does not ensure client-side single use.

When at-most-once exchange is required across concurrent callbacks, nodes or restarts, use a durable shared implementation of [`PendingAuthorizationStore`](https://javadoc.revetsec.com/com/revetsec/oauth/PendingAuthorizationStore.html) whose `consume(browserBinding, state)` removes a record atomically. At begin, call `begin.getPendingAuthorization().saveToResult(store, browserBinding)` and redirect only when the outcome is [`PendingAuthorizationSaveResult`](https://javadoc.revetsec.com/com/revetsec/oauth/PendingAuthorizationSaveResult.html)`.SAVED`; collision, capacity refusal, unavailable storage and indeterminate persistence remain explicit outcomes. An indeterminate write may already have taken effect and must not be blindly retried; at completion, use [`PendingAuthorizationSource`](https://javadoc.revetsec.com/com/revetsec/oauth/PendingAuthorizationSource.html)`.fromStore(store, browserBinding)`. The binding is a browser-specific secret, not a user ID. Store-mode opaque records are plaintext JSON containing sensitive state, including PKCE verifier/nonce and application data. The store must protect their confidentiality and integrity and the raw browser binding, including remote transport and access controls. The binding digest is unkeyed comparison data, not a MAC: a malicious store can alter fields and recompute it. Revetsec validates structure and flow bindings but does not authenticate attacker-controlled storage. A sealed cookie has its separate authenticated type/context; do not infer those protections for the store path. Revetsec checks its digest again after consume even if a custom store ignores the binding. [`InMemoryPendingAuthorizationStore`](https://javadoc.revetsec.com/com/revetsec/oauth/InMemoryPendingAuthorizationStore.html)`.fromDefaults()` is bounded and atomic within one process, but it cannot preserve a pending login across a restart or share it across nodes.

The high-level store path takes [`BrowserBinding`](https://javadoc.revetsec.com/com/revetsec/BrowserBinding.html), not a raw `String`. Generate new values with `BrowserBinding.fresh()`. Restore an exact value with `fromTrustedPersistence` only after recovering it from application-controlled protected server state. A request cookie, query field or form value is an untrusted comparison candidate: compare it to the server-held value and pass the server-held carrier to Revetsec; never call `fromTrustedPersistence` merely to type request text. The broad carrier preserves exact nonempty values through 65,536 Java UTF-16 code units, while OAuth/OIDC still require their existing strict UTF-8 processing. The low-level `PendingAuthorizationStore` SPI remains raw `String` so existing backend lookup framing is unchanged.

Well-formed OAuth/OIDC pending bindings over 65,536 code units are refused, although 1.0 development builds accepted them with a large enough store. A deployment needs to expire, clear or rotate state only when such an oversized live pending attempt or retained server-session binding actually exists, then start a newly authorized flow. Do not retry a possibly consumed authorization code. No account, credential, reference PostgreSQL schema, key or codec migration follows.

## Token and endpoint rules

Applications requesting a resource indicator can handle the provider’s `invalid_target` response as `OAuthEndpointError.INVALID_TARGET` in a checked authorization or endpoint rejection. [RFC 8707 §2](https://www.rfc-editor.org/rfc/rfc8707.html#section-2)

A client-credentials service can discover an issuer that publishes only a token endpoint, or configure that endpoint with `AuthorizationServerMetadata.Builder.tokenEndpoint`. Browser authorization requires the browser endpoint and device authorization requires the device endpoint. Authorization code always uses a fresh S256 PKCE verifier. Metadata that explicitly omits S256 from its advertised methods is rejected. When the field is absent, ordinary OAuth proceeds; `requirePkceAdvertised(true)` requires the advertisement. This policy still depends on the authorization server actually enforcing PKCE when its metadata is silent.

Direct client credentials and refresh use `requestClientCredentialsResult` and `refreshResult`; revocation uses `revokeResult`. Token, revocation and checked callback client rejections carry a fixed [`OAuthEndpointError`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthEndpointError.html) and, for endpoint rejections, the HTTP status. Every checked callback error remains a result, including a provider-reported temporary failure. Actual endpoint 429/5xx responses, malformed responses, metadata and transport failures remain exceptions.

Some servers, such as GitHub and Slack, answer a dead code or refresh token with HTTP 200 and an `error` member. The token and device authorization endpoints report such an answer as a rejection too, and it keeps status 200; a `temporarily_unavailable` error stays an exception. An answer that carries an error beside an access, refresh or ID token, or beside a device code, is refused as malformed, and nothing in it is released.

`TokenResponse.getGrantedScopes()` gives the scopes the server granted. When the response has no `scope` member, it gives the scopes this request named. For a refresh that did not set scopes, the `Optional` is then empty; any other request that named no scopes gives a present, empty set. Use `getScope()` to tell whether the server sent a `scope` at all. A server can also send an empty `scope`, as GitHub Apps do, whose permissions are not scopes. `getScope()` is then a present, empty string and the granted set is empty: the requested scopes are not used in its place. Some servers, such as Twitch, send an array with one scope per element. `getScope()` returns those elements joined with one space, and `getGrantedScopes()` the same set. A `scope` that is `null` or of another type, or a name that is empty, repeated or outside the OAuth scope characters, makes the response malformed.

`TokenResponse.getRequestStartedAt()` gives the client clock instant at transport submission, after local request preparation and the pre-request observer. When the provider supplies `expires_in`, `getExpiresAt()` adds that lifetime to the request start, so time spent waiting for the response counts toward expiry.

The client refuses token and metadata redirects, enforces HTTPS endpoints and bounded request and response sizes, and never repeats a revocation automatically. Only a valid DPoP nonce challenge permits one resubmission within the original deadline. The [`ClientCredentialsTokenSource`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientCredentialsTokenSource.html)`.getAccessTokenResult()` operation returns a currently valid cached/renewed token or a fixed endpoint rejection. Renewal is coordinated through one caller, and rejections remain values through shared renewal and backoff. If that caller is interrupted or runs out of its own time, a waiting caller starts a new renewal within its own deadline; an interruption is reported only to the interrupted caller. The source bounds an explicit token lifetime by both the provider expiry and the elapsed time since the token request began. Early renewal becomes eligible as soon as either wall time or monotonic elapsed time reaches the renewal window, even when the application clock advances slowly. The source starts with a 30-second retry delay and doubles it on consecutive failures. A longer token endpoint `Retry-After` extends the delay. Both are capped at five minutes. Discovery owns its separate HTTP failure cooldown. Cached metadata and client-credentials endpoint errors report the time remaining on the provider’s retry hint. That delay reaches zero if the local cooldown lasts longer. A still-valid prior token can remain available during failed early renewal, and exact-instance invalidation prevents using that rejected token again. If the clock fails while the source checks a fallback token, the source returns the provider’s rejection or throws the endpoint error and keeps its cooldown. Keep the client secret, authorization code, state, verifier and tokens out of application logs. `toString()` methods redact them; explicit token getters return the credential to the caller.

OAuth authorization-server discovery, OIDC provider discovery and resource-server metadata discovery treat a document as current only while both its wall-clock expiry and its elapsed-time TTL permit it. A paused wall clock cannot extend the TTL. An observed backward wall-clock step invalidates the cached document, including one that is only being kept through an outage.

Captured public metadata for Google, Apple and tenant-specific Microsoft Entra is under `src/test/resources/fixtures/`. Tenant-specific Entra issuers work with exact metadata comparison. The generic OAuth metadata parser remains exact. OIDC `common` and `organizations` discovery can use the explicit [fixed Entra issuer policy](oidc-issuer-policy.md); this does not loosen the generic OAuth parser. The offline Keycloak integration test covers confidential and public code flows, client credentials, refresh and revocation. A live GitHub token-endpoint probe has not been run because no OAuth app/client ID was provided; the tests use synthetic HTTP 200 error responses.

A discovery document whose issuer does not match the configured issuer throws a fixed `OAuthConfigurationException` with reason `ISSUER_MISMATCH`, including discovery during OAuth/OIDC completion and cached failure delivery. It is a provider/configuration failure. A mismatching issuer in the browser callback or saved flow remains a checked callback rejection. Direct metadata parse results keep their document-level mismatch reason; they do not classify a browser callback. These failures do not trigger another discovery candidate or a token POST.

`ClientCredentialsTokenSource.Builder.build()` requires a confidential client authentication strategy and rejects `none` with `IllegalArgumentException`. This local check makes no secret/key-provider call and performs no discovery or signing. Basic, POST and private-key strategies still depend on valid registration and compatible provider metadata at request time; construction does not prove remote capability.

Discovery coordinates concurrent callers and bounds refresh attempts. A valid `Retry-After` on a discovery failure can extend the shared cooldown to a maximum of ten minutes. A caller interrupted or out of time before admission consumes no discovery attempt. Cancellation after a request starts retains that attempt charge but does not install shared failure backoff, and a waiting caller then starts an attempt of its own; cancelling a waiter leaves the leader running. Shared discovery failures preserve fixed reason/status data through fresh exceptions, without another caller's mutable diagnostics or transport cause. Their retry hints count down with monotonic elapsed time.

### When a provider's discovery document is unavailable

An expired discovery document stays in use for a limited time when its replacement cannot be fetched. Sign-in starts, callbacks, device polling, introspection and discovery-based access-token validation then keep working through an outage of the discovery address. Set the limit with `discoveryMaximumStaleness` on [`OAuthClient.Builder`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthClient.Builder.html), `OidcClient.Builder` or [`JwtAccessTokenValidator.Builder`](https://javadoc.revetsec.com/com/revetsec/oauth/JwtAccessTokenValidator.Builder.html). It counts from the document's expiry, by both the wall clock and elapsed time. The default is 12 hours and the maximum 24; zero never uses an expired document. A `TokenIntrospectionClient` takes the setting from its `OAuthClient`.

- **Only an outage counts.** The expired document is used after a network failure or timeout, HTTP 429 or HTTP 5xx, and until the wait after that failure ends. Any other answer drops it at once, and calls fail: another HTTP error, a redirect, the wrong content type, or a document that does not parse, names another issuer or has a refused endpoint.
- **What you accept.** If the provider moves an endpoint, or announces a new requirement, while its discovery address is failing, the client learns of it late: at the first successful fetch, or when the limit ends. While that address answers, a change is picked up when the document's normal lifetime ends.
- **Waiting.** After one failure the next attempt waits 30 seconds by default, and repeated failures wait up to five minutes. No request is sent during that wait. While one caller refetches, the others use the expired document at once. The caller that refetches gives it at most half of its remaining time, so a provider that accepts the connection and never answers leaves time for the call itself.
- **Seeing it.** `OAuthObserver.didServeStaleMetadata` reports the discovery address, without its query, and how much longer the document can be used. `warmUp()` never succeeds with an expired document; it throws the fetch failure.

Without a usable document, for example at first start, calls fail until an attempt succeeds. You can lower `discoveryCooldown` (minimum one second), raise `minimumTimeToLive`, give `JwtAccessTokenValidator` an explicit `jwksSource` so it needs no discovery, or configure provider metadata yourself and own its updates.

### Where the discovery document is looked up

An `OidcClient` reads only the issuer's OpenID Connect discovery address. `OAuthClient`, `TokenIntrospectionClient` and `JwtAccessTokenValidator` try up to three addresses in order: the RFC 8414 address, then the OpenID Connect discovery document with its well-known path placed before the issuer's path, and then after it. An HTTP 4xx other than 429 means that an address has no document, and the next one is tried. Anything else is final: 429, 5xx, a redirect, the wrong content type, a network failure, or a JSON document that fails a check. If no address has a document, the exception carries the first status other than 404, 405 or 410, or 404 when there was none.

For a provider that answers a missing RFC 8414 address with a 5xx status, a redirect or a web page, configure its endpoints with `OAuthClient.withAuthorizationServerMetadata`, or give `JwtAccessTokenValidator` an explicit `jwksSource`.

A later address cannot quietly weaken a running `OAuthClient`. If the last accepted document announced the RFC 9207 `iss` parameter or required pushed authorization requests, a document from a later address that omits either one is not accepted until 24 hours after the last one expired. The first fetch has no earlier document to compare with. If you know that your provider sends `iss` or requires pushed requests, set `issuerParameterPolicy(IssuerParameterPolicy.REQUIRED)` or `requirePushedAuthorizationRequests(true)`, which hold whatever the document says.

## Private-key client assertions

The application owns registration, private keys and rotation. Revetsec prepares a fresh signed assertion for each actual token, refresh, code, revocation or introspection POST:

```java
// Share this thread-safe signer across requests.
var signer = JwsSigner.fromRsaKeyPair(privateKey, publicKey, JwsAlgorithm.PS256);
var key = ClientAssertionSigningKey.withSigner(signer)
  .keyId(registeredKeyId)
  .build();
var authentication = ClientAuthentication.fromPrivateKeyJwt(
  ClientAssertionKeyProvider.fromKey(key));
```

The [`ClientAssertionSigningKey`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientAssertionSigningKey.html) configuration requires a key ID or exactly 32 bytes of SHA-256 certificate digest, optionally both. Its builder intentionally has no `fromSigner` convenience: the signer alone cannot satisfy the identifier requirement. A rotating [`ClientAssertionKeyProvider`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientAssertionKeyProvider.html) returns one immutable signer/header snapshot per POST on the caller's thread and must cooperate with its remaining budget. Builds, cached service tokens and waiting callers make no key callback. Client assertions accept PS256, PS384, PS512, RS256, RS384, RS512, ES256/P-256, ES384/P-384 and Ed25519; the selected algorithm must match any applicable advertised role list, and `ClientAssertionSigningKey.withSigner` refuses ML-DSA signers with `IllegalArgumentException`. There is no negotiation or authentication fallback.

The default assertion has `typ=client-authentication+jwt`, sole `aud` equal to the exact configured issuer, `iss=sub=clientId`, whole-second `iat=nbf`, a 60-second `exp` and a fresh 32-byte random `jti`. `withPrivateKeyJwt(provider)` allows exact whole-second lifetime in [1, 300]. Explicit `audience(`[`ClientAssertionAudience`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientAssertionAudience.html)`.TOKEN_ENDPOINT)` compatibility uses `typ=JWT` and the exact actual POST URI, including the revocation or introspection target and its query escaping. Every asserted POST must have the configured issuer's scheme, ASCII host and effective port; a present cross-origin token endpoint also fails introspection preparation.

Token and revocation metadata with absent authentication methods defaults to Basic and therefore cannot authorize private-key assertions. Configure or advertise `private_key_jwt` for each applicable role. Introspection-only explicit configuration may omit its method/algorithm lists; it needs no browser, token or JWKS discovery. An override of another introspection endpoint does not inherit that other endpoint's lists. The same endpoint retains its lists across host case, explicit default port and percent-escape hex case changes; its actual assertion audience still preserves the supplied URI string. Missing signing algorithms mean the explicitly configured signer represents an out-of-band registered credential; present empty or excluding lists fail closed. ID-token algorithms do not authorize client assertions.

The form contains `client_id`, the fixed `client_assertion_type` and `client_assertion`; no Basic header or `client_secret` is sent. Private-key client authentication cannot be used with HMAC ID tokens. Key and signing failures are fixed-message [`OAuthConfigurationException`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthConfigurationException.html) instances without application/provider causes. Deadline failures remain transport exceptions. None becomes an invalid-user result. A preparation failure fires `didFailClientAssertionPreparation` before the credential endpoint's HTTP lifecycle; expiry or deadline exhaustion after `willRequestEndpoint` fires only `didFailEndpoint`. No automatic assertion regeneration or retry occurs. The original operation deadline covers discovery, key selection, signing and transport; provider/JCA execution is cooperative. Do not log assertion bodies or explicit identifier/digest getters.

Local private-key checks cover Keycloak 26.8.4 and node-oidc-provider 9.16.2 with three algorithms, both audience modes and each POST role. Keycloak's endpoint audience mode rejects revocation because its accepted audience list omits that endpoint; use the default issuer mode for this provider version. Node's RS384 support is explicitly enabled in the test fixture. Its absent revocation/introspection authentication lists require trusted explicit settings matching registration. See [the local provider results](../COMPATIBILITY.md#local-private-key-client-authentication). Hosted qualification remains unproven. The selected comprehensive OIDF private-key profile and its exclusions are recorded in [COMPATIBILITY.md](../COMPATIBILITY.md#selected-comprehensive-oidf-private-key-profile). [Compiled application recipes and redacted local captures](../examples/rsa-oidc/README.md) demonstrate registration, role metadata, cache behavior and explicit endpoint compatibility.

## Use a platform-issued identity

A workload often already has an identity: Kubernetes gives a pod a service account token, and GitHub Actions gives a job an identity token. An authorization server that trusts the platform accepts that token as the client's authentication, so you have no client secret or private key to store and rotate. Register the platform's issuer, subject and audience with the authorization server first, for example as a federated credential in Microsoft Entra ID.

```java
var assertions = ClientAssertionProvider.fromFile(
  Path.of(System.getenv("AZURE_FEDERATED_TOKEN_FILE")));
var authentication = ClientAuthentication.fromClientAssertion(
  assertions, "api://AzureADTokenExchange");
// Share this thread-safe client across requests.
var client = OAuthClient.withIssuer("https://login.microsoftonline.com/" + tenantId + "/v2.0")
  .clientId(clientId)
  .clientAuthentication(authentication)
  .build();
// Share this thread-safe source across requests.
var tokens = ClientCredentialsTokenSource.withClient(client)
  .scopes(Set.of("https://graph.microsoft.com/.default"))
  .build();
```

[`fromClientAssertion`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientAuthentication.html) takes the exact audience that the authorization server expects. It works for every request that authenticates the client: codes, refreshes, client credentials, device authorization, pushed authorization requests, revocation, introspection and the two grants [below](#call-another-api-for-the-user).

**What is checked before the token is sent.** The platform's token is a credential: whoever receives it can use it until it expires. Revetsec sends it only if

- the endpoint has the same scheme, host and port as the configured issuer (this and the next point are checked before your provider is called);
- the endpoint lists `private_key_jwt` as an authentication method. One exception: an introspection endpoint whose methods are not published at all is accepted, because many servers leave them out. A published list without `private_key_jwt` is refused there too;
- it is a compact signed JWT of at most 64 KiB;
- its `aud` is exactly the configured audience, and nothing else. Case matters;
- its `exp` is in the future, both when it is read and again just before the request is sent.

Revetsec has no key for the platform's signature and does not verify it, and it does not check `iss` or `sub`. The authorization server does both.

**Where the token comes from.** [`ClientAssertionProvider.fromFile`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientAssertionProvider.html#fromFile(java.nio.file.Path)) reads the file again for each request, so a token that Kubernetes replaces is picked up without a restart. For a platform that hands out tokens another way, implement the interface. GitHub Actions answers an HTTP request; the [workload identity example](../examples/workload-identity/README.md) has that callback. Your callback runs on the thread that needs the token, once per request and never for a cached access token. Return within the given time.

**Failures.** Each one is an [`OAuthConfigurationException`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthConfigurationException.html), and nothing was sent. Its message never contains the token, the file name or your exception's text.

| Reason | Meaning |
| --- | --- |
| `CLIENT_ASSERTION_UNAVAILABLE` | The file is missing, unreadable or empty, or the provider failed or returned null |
| `CLIENT_ASSERTION_MALFORMED` | The value is not a signed JWT with an expiry |
| `CLIENT_ASSERTION_AUDIENCE_MISMATCH` | The token was issued for another audience |
| `CLIENT_ASSERTION_EXPIRED` | The token has expired |
| `CLIENT_ASSERTION_ENDPOINT_MISMATCH` | The endpoint is on another origin, or does not list `private_key_jwt`. For introspection, only a published list without it is refused |

A `ClientCredentialsTokenSource` keeps serving a still valid access token during such a failure, and tries again after its usual wait, which starts at 30 seconds. A device poll reports an unavailable or expired token as retryable. The other reasons end the poll, because waiting cannot repair them.

**Common mistakes.**

- *Using the pod's default service account token.* It is addressed to the cluster's own API server. Project a separate token with the audience of your authorization server and a short lifetime.
- *Writing the file from another process.* Whoever can write it chooses your workload's identity. Protect it like a private key. If your own process writes it, write a new file and rename it over the old one. A token that is only partly written is malformed, which ends a device poll.
- *Reusing a single-use token.* Some servers accept an assertion once. Keycloak does so for an OpenID Connect identity provider unless the provider allows reuse. Revetsec never repeats a request by itself, but a file that has not changed gives the same token to the next request.
- *Sending it to Revetsec's own issuer.* `OAuthAuthorizationServer` does not accept a platform-issued JWT as client authentication. Its clients can sign with [their own key](oauth-server-application-contracts.md#authenticate-clients-with-their-own-key).

Google Cloud, AWS STS and AKS identity bindings use other protocols. Use their own libraries.

## Call another API for the user

Your API received a user's access token and must call a second API for the same user. Do not forward the token: it was issued for your API. Ask the authorization server for a new one. Which request to use depends on the server.

| Server | Request |
| --- | --- |
| Microsoft Entra ID | On-behalf-of, with `requestJwtBearerResult` |
| A server with RFC 8693 token exchange, such as Keycloak, Okta or Auth0 | `requestTokenExchangeResult` |

**Validate first, and use one variable.** Exchange only a token that your validator has just accepted. Neither method validates it, and Revetsec cannot tell whether the token you validated is the token you pass. A rejected or missing token must end the request.

### On-behalf-of with Microsoft Entra ID

Build `validator` with the [settings for Microsoft Entra ID](compatibility-modes.md#accesstokencompatibilitymodeuntyped_access_tokens). Without them it refuses every Entra access token, because Entra does not mark access tokens with their own type.

```java
if (!(validator.validateResult(bearerToken)
    instanceof AccessTokenValidationResult.Succeeded)) {
  // With introspection, RejectedEndpoint means that your own client was refused: answer 503, not 401.
  return unauthorized();
}
// Check here that this user may use the feature.
var issued = client.requestJwtBearerResult(
  SecurityToken.fromBearerToken(bearerToken),
  TokenRequestOptions.builder()
    .scopes(Set.of("https://graph.microsoft.com/User.Read"))
    .additionalParameters(Map.of("requested_token_use", "on_behalf_of"))
    .build());
if (issued instanceof OAuthTokenRequestResult.Succeeded success) {
  return callGraph(success.getTokens().getAccessToken());
}
if (issued instanceof OAuthTokenRequestResult.Rejected rejected) {
  return refused(rejected.getError(), rejected.getClaimsChallenge());
}
```

**When the user must sign in again.** Entra can refuse with `interaction_required` and name the claims it needs, for example because the second API requires multifactor authentication. [`getClaimsChallenge()`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthTokenRequestResult.Rejected.html#getClaimsChallenge()) returns them as JSON text. Answer your own caller with status 401 and this header, so that its sign-in library can repeat the sign-in with those claims:

```text
WWW-Authenticate: Bearer error="insufficient_claims", claims="<the JSON text, base64 encoded>"
```

The text comes from the provider. Encode it as shown, and never put it into a page. It is empty when the provider sent none, when it is longer than 8,192 characters, or when it is not one JSON object in printable ASCII.

### Token exchange

```java
// The server that issued bearerToken. Share this thread-safe client across requests.
var exchangeClient = OAuthClient.withIssuer(callerTokenIssuer)
  .clientId(exchangeClientId)
  .clientAuthentication(ClientAuthentication.fromClientSecretBasic(exchangeClientSecret))
  .build();

var exchange = TokenExchangeRequest.withSubjectToken(SecurityToken.fromBearerToken(bearerToken))
  .requestedTokenType(SecurityTokenType.accessTokenInstance())
  .audiences(List.of("orders-api"))
  .build();
var result = exchangeClient.requestTokenExchangeResult(exchange, TokenRequestOptions.builder().build());
if (result instanceof OAuthTokenExchangeResult.AccessTokenIssued issued) {
  return callOrders(issued.getTokens().getAccessToken());
}
```

Auth0's documentation requires a requested type; Okta's leaves it out. Without one, only an access token is accepted. `audiences` are names that the server defines; RFC 8707 resource URIs go into `TokenRequestOptions.resources`.

An exchange can also issue something that is not an access token. The server says which kind in `issued_token_type`, and Revetsec decides by that member alone:

| Outcome | Meaning |
| --- | --- |
| `AccessTokenIssued` | An access token, for the second API |
| `SecurityTokenIssued` | Another kind of token that you asked for. It is not an access token, even if the server labels it `Bearer` |
| `Rejected` | The server refused the request |

An answer with another type than the one requested throws `OAuthValidationException` with `ISSUED_TOKEN_TYPE_MISMATCH`, and the token is not released.

### Rules for both requests

- **Authorization server.** The incoming token is sent to the server that the `OAuthClient` is configured for. Use a client that is registered with the server that issued the token, or with a server that is meant to accept it, as in the [MCP flow](#mcp-enterprise-managed-authorization) below. Any other server receives a credential that still works. Revetsec does not compare the two.
- **Scopes.** The client's own scopes and resources are not applied. Only what `TokenRequestOptions` names is requested.
- **Client.** A public client cannot make these requests.
- **Bearer tokens only.** `SecurityToken.fromBearerToken` takes a token that the caller presented in an `Authorization: Bearer` header. A token that is bound to the caller's key cannot be passed on this way.
- **No retry.** A failed request is never repeated by itself. After `invalid_grant`, get a new token from your caller.
- **Caching.** Revetsec does not cache these tokens. If you do, build the key from a digest of the complete incoming token together with the audiences, resources and scopes, and let the entry expire no later than the incoming token. A key with only the user's `sub` gives one session's access to another.

To test these calls without a provider, use the fake provider of the [test kit](../testkit/README.md). It answers both requests for its own access tokens, can refuse one with a claims challenge, and can issue the platform token of a [platform-issued identity](#use-a-platform-issued-identity).

## MCP enterprise-managed authorization

With enterprise-managed authorization, the company's identity provider decides which MCP servers an employee's client may use. Revetsec's own issuer can be the server on the receiving side; see [Enterprise-managed authorization](enterprise-managed-authorization.md). The client makes both requests from the previous section in turn: it exchanges the user's ID token for an identity assertion (an ID-JAG) at the identity provider, then presents that assertion to the MCP server's authorization server.

```java
var exchange = TokenExchangeRequest.withSubjectToken(SecurityToken.fromValue(
    SecurityTokenType.idTokenInstance(),
    authentication.getIdToken().toCompactSerialization()))
  .requestedTokenType(SecurityTokenType.fromUri("urn:ietf:params:oauth:token-type:id-jag"))
  .audiences(List.of(mcpAuthorizationServerIssuer))
  .build();
var resource = TokenRequestOptions.builder()
  .resources(List.of(mcpServerUri))
  .scopes(scopes)
  .build();
if (identityProviderClient.requestTokenExchangeResult(exchange, resource)
    instanceof OAuthTokenExchangeResult.SecurityTokenIssued grant) {
  var tokens = mcpAuthorizationServerClient.requestJwtBearerResult(
    grant.getSecurityToken(),
    TokenRequestOptions.builder().scopes(scopes).build());
}
```

`identityProviderClient` and `mcpAuthorizationServerClient` are two `OAuthClient` instances with separate registrations. Take the authorization server's issuer from configuration or from the MCP server's validated resource metadata. The ID-JAG is still an Internet draft, so its type has no constant here. When the access token expires, start again with the exchange; an ID-JAG is short-lived and may be accepted only once.

The tests for this section and the two before it use a local server. They have not been run against Microsoft Entra ID, Okta, Auth0 or Keycloak. See [the provider table](../COMPATIBILITY.md#workload-identity-and-token-exchange).

## RP-Initiated Logout

The [logout guide](oidc-logout.md) covers explicit credential-hint retention, local POST/CSRF authorization and session termination, trusted end-session configuration, save-before-browser delivery and correlation-only returns. Logout has separate pending state; it neither replaces the original continuity reference nor creates authentication from a returned state.

## Provider error links

`AuthorizationResponse.getErrorUri()` exposes parsed, untrusted provider error data. Absolute URI syntax does not authorize its scheme, host or navigation. Core neither fetches nor follows it and supplies no automatic browser redirect. Keep it as diagnostic data; an application that deliberately offers a link must use its own exact HTTPS destination allowlist, reject user information and unexpected ports/paths/fragments, and escape output. A valid callback or pending-state match does not establish this link as trusted.

OIDC applications configure ordered request preferences separately from local ACR acceptance and preserve that acceptance through refresh. See [OIDC flow assurance and session references](oidc-flow-assurance.md), including the required reauthentication for version-1 stored references. Token revocation composes explicitly through this OAuth client; it remains distinct from local session invalidation and provider logout.

## Device authorization for terminal applications

An application that cannot receive a browser callback can start an [RFC 8628 device authorization](https://www.rfc-editor.org/rfc/rfc8628.html). Register the device grant with the provider. A public CLI uses `ClientAuthentication.noneInstance()`. Set the requested scopes on the client or in `TokenRequestOptions`. The provider can advertise `device_authorization_endpoint` through discovery, or the application can configure it with `AuthorizationServerMetadata.Builder.deviceAuthorizationEndpoint`. A device-only provider can omit the browser authorization endpoint.

```java
var options = TokenRequestOptions.builder().scopes(Set.of("read")).build();
var result = client.beginDeviceAuthorizationResult(options);
if (!(result instanceof DeviceAuthorizationResult.Started started)) {
    return;
}
var grant = started.getAuthorization();
System.out.printf("Open %s and enter %s%n", grant.getVerificationUri().toASCIIString(), grant.getUserCode());
try {
    for (;;) {
        var poll = grant.pollResult();
        if (poll instanceof DeviceTokenPollResult.Retryable retry) {
            TimeUnit.NANOSECONDS.sleep(retry.getRetryAfter().toNanos());
        } else if (poll instanceof DeviceTokenPollResult.Succeeded success) {
            useTokens(success.getTokens());
            break;
        } else {
            break;
        }
    }
} finally {
    grant.cancel();
}
```

The application supplies `useTokens` and handles interruption in its caller. Schedulers can call `pollResult()` once per scheduled task. Each `Retryable` result provides a `getReason()` and a `getRetryAfter()` delay bounded by the grant’s remaining lifetime.

| Retry reason | What the caller can expect |
| --- | --- |
| `INTERVAL_NOT_ELAPSED`, `POLL_IN_PROGRESS` | An early or concurrent call returns a delay without sending another POST. The initial interval defaults to five seconds. |
| `AUTHORIZATION_PENDING`, `SLOW_DOWN` | The provider is waiting for authorization or has requested slower polling. Each `slow_down` adds five seconds to the provider’s minimum interval. A longer `Retry-After` delays the next attempt. HTTP dates are measured from receipt of the response. |
| `DISCOVERY_UNAVAILABLE`, `DISCOVERY_ATTEMPT_LIMIT`, `CLIENT_ASSERTION_UNAVAILABLE` | A temporary discovery failure, or a signing key or platform-issued assertion that is missing or expired, before token submission keeps the grant available after the current interval. Discovery fails only when no expired document can be used either, and it enforces its shared cooldown. |
| `SIGNING_KEYS_UNAVAILABLE` | OpenID Connect only: the provider's key set could not be loaded for now. The device code was not sent, and the grant remains available after the current interval. |
| `CLOCK_UNAVAILABLE` | A pre-submission clock failure preserves the grant and its current interval. If the clock is unavailable when interpreting an optional retry date, the provider outcome still applies and the client uses the polling interval. |
| `NETWORK_FAILURE` | A failure before the token request is submitted preserves the current interval. A network failure after submission doubles it. The next pending or slowdown response resumes the provider’s minimum interval, including any five-second increases. |

Each request uses the client’s normal deadline and each poll also respects the grant’s remaining monotonic lifetime.

If polling is interrupted before the token POST is submitted, another caller can resume the grant. Interruption after submission closes the grant because the provider may already have issued credentials. A successful poll releases credentials once. Device polling returns `ACCESS_DENIED` for both the standard `access_denied` and Microsoft Entra’s `authorization_declined`. The `authorization_pending`, `slow_down`, denial and `expired_token` answers are recognized on HTTP 200 and on every 4xx status: the standard status is 400, GitHub answers 200, Auth0 uses 403 and 429, and Google uses 403, 428 and 429. Any other error code on HTTP 200 or a 4xx status is a `Rejected` result that finishes the grant. A `temporarily_unavailable` error, a 429 with another code, a 5xx response, or an `error` beside a token on HTTP 200 throws an exception, releases no credentials and finishes the grant. If the grant has expired or the first permitted poll would reach or exceed its expiry, `beginDeviceAuthorizationResult` returns `DeviceAuthorizationResult.Expired`. Start a fresh request to obtain usable instructions. After instructions are issued, expiration and local cancellation are `Closed` outcomes. To stop a background UI interaction, call `grant.cancel()`. It discards the device code locally. Cancellation before transport submission prevents the token POST. A request already submitted can finish at the provider, and its response releases no credentials to the caller. The application must start another authorization to continue after cancellation.

Display the verification URI and user code only for the local user who requested the login. A QR code may use `getVerificationUriComplete()` when the provider supplies it. Also display the user code so the user can compare it with the provider's confirmation page. Verification URIs follow the client's URI policy. Device handles expire after at most 24 hours. The parser accepts printable ASCII user codes up to 256 characters, device codes up to 16,384 characters, and verification URIs up to 8,192 characters. Keep URLs containing user codes and token responses out of logs. The device code stays inside the handle. Each poll consults the client’s current metadata and checks that the device and token endpoints still match those selected for this grant. An endpoint change requires a fresh authorization.

Run the [standalone Java 17 CLI](../examples/device-authorization/README.md) with a registered public device client.

### Sign in with a verified OpenID Connect identity

Use a provider that issues an ID token with the device token response when the client requests `openid`. Register the device grant and applicable scopes with that provider. Microsoft Entra documents this behavior for its device code flow. RFC 8628 alone specifies an OAuth grant and makes no promise about identity. [Microsoft device authorization flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code)

```java
var client = OidcClient.withIssuer(issuer)
        .clientId(registeredClientId)
        .clientAuthentication(ClientAuthentication.noneInstance())
        .enableDeviceAuthentication(true)
        .build();
var start = client.beginDeviceAuthenticationResult();
if (start instanceof OidcDeviceAuthenticationStartResult.Started started) {
    var grant = started.getDeviceAuthentication();
    System.out.printf("Open %s and enter %s%n", grant.getVerificationUri(), grant.getUserCode());
    try {
        while (true) {
            var result = grant.pollResult();
            if (result instanceof OidcDevicePollResult.Retryable retry) {
                TimeUnit.NANOSECONDS.sleep(retry.getRetryAfter().toNanos());
                continue;
            }
            if (result instanceof OidcDevicePollResult.Succeeded success) {
                signIn(success.getAuthentication());
            }
            break;
        }
    } finally {
        grant.cancel();
    }
}
```

The application supplies the trusted issuer, registered client ID and `signIn`. Discovery supplies the device and token endpoints. A trusted explicit configuration may supply `OidcProviderMetadata.Builder.deviceAuthorizationEndpoint`. A device-only client can omit its redirect URI. The OIDC provider metadata must still advertise the authorization endpoint, the code response type, a JWKS URI and a supported signing algorithm. Device authentication adds `openid` to the configured scopes and uses the configured resources. The provider-hosted interaction has no browser callback, application-generated nonce, PKCE verifier or authorization code. The client pins both endpoints to the original grant and checks issuer, signature, audience, subject, token times, any access-token hash and the configured ACR requirement before releasing the identity or credentials. A provider may include its own signed nonce. The client retains its digest for later session-continuity checks. An ID-token rejection consumes the grant. The client loads the provider's signing keys before it sends the device code, unless a usable key set is cached. If they cannot be loaded for now, the poll returns `SIGNING_KEYS_UNAVAILABLE`; after a lasting failure, such as a response that is not a key set, it throws `JwksUnavailableException` and the grant is finished. If the clock fails during ID-token validation after a successful token exchange, polling throws `OAuthConfigurationException` with reason `CLOCK_UNAVAILABLE`. The grant is finished and the application must start a new sign-in. A locally cancelled or expired grant releases no identity.

### Google TVs and Limited Input devices

Register Google's device client and choose a supported scope, such as `https://www.googleapis.com/auth/drive.file` for applicable Drive access. Enable `googleDeviceAuthorizationCompatibility(true)` on an `OAuthClient` configured with the issuer `https://accounts.google.com` and `ClientAuthentication.fromClientSecretPost(...)`. Discovery selects the endpoints. Set at least one scope on the client or in the request options. The Google profile checks the effective scope set before discovery and sends it with the client ID in the initial request. Polling sends the registered secret to the token endpoint.

The local provider fixtures cover Google's `verification_url`, pending and slowdown responses, and device-request quota errors. For the runnable command and the start-response mappings, see the [Java 17 CLI](../examples/device-authorization/README.md#google-device-registration) and the [compatibility registry](compatibility-modes.md#oauthclientbuildergoogledeviceauthorizationcompatibilitytrue).

## Protected resource discovery

[ResourceChallenge](../src/main/java/com/revetsec/oauth/ResourceChallenge.java) parses all WWW-Authenticate values together. Keep the scheme, scope, error and resource metadata location from one challenge together. A successful parse authenticates none of them. Pass the expected resource as the first argument to [ProtectedResourceDocument.fromJsonResult](../src/main/java/com/revetsec/oauth/ProtectedResourceDocument.java). Inspect the document only after exact resource matching. [ResourceDiscoveryOptions](../src/main/java/com/revetsec/oauth/ResourceDiscoveryOptions.java) controls the loopback exception. See [RFC 9728 §3.3](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.3).

The application owns HTTP and trust. Authorize the exact resource, metadata URI and selected issuer separately before sending requests. Use a credential-free client, bounded bodies and a total deadline. Do not follow redirects. Fall back to the root location only after a genuine absence of the path-specific document. The [loopback example](../examples/self-issued/src/main/java/example/issuer/ResourceDiscovery.java) is a local integration fixture. Keep insecure loopback disabled in production.

## Use proof-bound credentials

Set `requireDpop(true)` on the OAuth or OIDC client. Configure `dpopKeySealer` for a browser redirect. The client uses one ES256 key through authorization, pushed requests, code redemption and refresh. Device polls keep their own grant key. For exchange, pass only unbound subject and actor tokens. Token type checks remain mandatory even when metadata omits algorithms.

Persist `DpopKey.toSealedForm` under a grant-specific context and restore it through `fromSealedFormResult`. Restore both tokens with that key. Keep the trusted grant mode separately. See [rollout and lost keys](migration-1.3.0.md).

Only a direct refresh by a DPoP-enabled public client may use `allowDpopUpgrade(true)`. Use it once for a known unbound grant at a trusted external provider that explicitly supports migration. A lost key requires a new login. When the provider keeps the old refresh string, bind it to the new key before saving the replacement grant.

```java
var options = TokenRequestOptions.builder().allowDpopUpgrade(true).build();
var result = client.refreshResult(old, options);
if (result instanceof OAuthTokenRequestResult.Succeeded success) {
  var tokens = success.getTokens();
  var key = tokens.getAccessToken().getDpopKey().orElseThrow();
  var refresh = tokens.getRefreshToken()
      .orElseGet(() -> RefreshToken.fromValue(old.getValue(), key));
  // Save the tokens, sealed key and bound mode together before use.
  grants.replaceBoundGrant(tokens.getAccessToken(), refresh, key);
}
```

Share a `DpopRequestSigner` within the client boundary. Call `sign` for each request with its bound token, method and final HTTPS URI. Send both header values once and disable redirects. Call `processResponseResult` with all headers even on success. A prepared retry is an option for a safe operation and does no I/O. A refreshed token, a changed URL or another operation requires a new proof.

An explicit valid `use_dpop_nonce` challenge with a fresh nonce allows at most one immediate resubmission of a token or pushed authorization request or one UserInfo GET within the same budget. Each uses a fresh proof and client assertion where required. A token or pushed-request refusal may include extension fields or an empty diagnostic string. A credential, token success field or `request_uri` in the same body prevents resubmission even if its value is null. Device login waits for its next scheduled poll. Revocation stays independent. Lost replies, ordinary 401s, malformed challenges and transport failures never justify replay. See [failure effects](failure-effects.md).

For a rotating credential shared by workers use the [delegated refresh coordinator](../examples/delegated-refresh/README.md). It supports both OAuth and OpenID Connect clients. Only a ready result releases an access token. It never supplies a checked UserInfo session.

### Operate a refresh family

Only a `Ready` result carries usable access. Check the current session and account generation again before using it. A successful provider reply still needs two store writes. The first publishes a protected successor that cannot rotate. The second confirms the store time and remaining lifetime. A worker interrupted between them leaves a successor another reader can check without another provider request.

Allow enough time for the provider and durable storage. The ownership lease uses the remaining caller budget up to 60 seconds. The provider gets a shorter deadline to leave time for publication. A caller that runs out of time after confirmed publication can read again with a new budget.

| Observed outcome | Application action |
| --- | --- |
| Another worker is preparing or sending | Wait within the caller's remaining budget and read again. Only a preparation that expired before admission can be reclaimed. |
| A recognized `invalid_grant` | End local access and require a new login. |
| Another final endpoint refusal, including `invalid_client` | Keep the family on terminal hold. Fix the configuration before asking the user to sign in again. |
| Timeout after possible submission, HTTP 429 or 5xx, unreadable reply or uncertain commit | Withhold access. Read authoritative state again. If the outcome is still unknown, reconcile or start a new grant. Never send the old credential again. |
| `CONFLICT` | On `resumeResult`, the approved revision is stale. Read again without recording a hold or reusing the approval. For `Unavailable`, retry acquisition within the caller’s budget. |
| An OIDC result with a resumable revision | Repair verification, then authorize one explicit `resumeResult` against that exact revision. It can spend the replacement. The limit is one recovery refresh over the lifetime of the family. |
| `POLICY_MISMATCH` | Use the original policy to retire the old family. Start a new grant for the changed policy. |

Keep the tenant and registration tied to one policy ID. A change to authentication method, proof mode, minimum remaining lifetime, resource list, request parameters or OIDC verification policy can strand existing families. Verify client credentials against a disposable grant before rollout. Pause affected workers during a credential change if the provider cannot overlap credentials. Preserve old keys for reading and cleanup.

Use the [example's closure procedure](../examples/delegated-refresh/README.md#close-and-reconcile) for revocation. A remote success response does not prove that every access token stopped working.
