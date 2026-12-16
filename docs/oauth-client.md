# OAuth client guide

The OAuth client supports authorization code with PKCE S256, device authorization, client credentials, refresh and revocation. The client returns credentials. Use [`OidcClient`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcClient.html) for OpenID Connect identity validation.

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

`TokenResponse.getGrantedScopes()` gives the scopes the server granted. When the response has no `scope` member, it gives the scopes this request named. For a refresh that did not set scopes, the `Optional` is then empty; any other request that named no scopes gives a present, empty set. Use `getScope()` to tell whether the server sent a `scope` at all. A server can also send an empty `scope`, as GitHub Apps do, whose permissions are not scopes. `getScope()` is then a present, empty string and the granted set is empty: the requested scopes are not used in its place. Some servers, such as Twitch, send an array with one scope per element. `getScope()` returns those elements joined with one space, and `getGrantedScopes()` the same set. A `scope` that is `null` or of another type, or a name that is empty, repeated or outside the OAuth scope characters, makes the response malformed.

`TokenResponse.getRequestStartedAt()` gives the client clock instant at transport submission, after local request preparation and the pre-request observer. When the provider supplies `expires_in`, `getExpiresAt()` adds that lifetime to the request start, so time spent waiting for the response counts toward expiry.

The client refuses token and metadata redirects, enforces HTTPS endpoints and bounded request and response sizes, and never retries an authorization-code exchange, refresh or revocation automatically. The [`ClientCredentialsTokenSource`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientCredentialsTokenSource.html)`.getAccessTokenResult()` operation returns a currently valid cached/renewed token or a fixed endpoint rejection. Renewal is coordinated through one caller, and rejections remain values through shared renewal and backoff. The source bounds an explicit token lifetime by both the provider expiry and the elapsed time since the token request began. Early renewal becomes eligible as soon as either wall time or monotonic elapsed time reaches the renewal window, even when the application clock advances slowly. The source starts with a 30-second retry delay and doubles it on consecutive failures. A longer token endpoint `Retry-After` extends the delay. Both are capped at five minutes. Discovery owns its separate HTTP failure cooldown. Cached metadata and client-credentials endpoint errors report the time remaining on the provider’s retry hint. That delay reaches zero if the local cooldown lasts longer. A still-valid prior token can remain available during failed early renewal, and exact-instance invalidation prevents using that rejected token again. If the clock fails while the source checks a fallback token, the source returns the provider’s rejection or throws the endpoint error and keeps its cooldown. Keep the client secret, authorization code, state, verifier and tokens out of application logs. `toString()` methods redact them; explicit token getters return the credential to the caller.

OAuth authorization-server discovery, OIDC provider discovery and resource-server metadata discovery reuse a document only while both its wall-clock expiry and its elapsed-time TTL permit it. A paused wall clock cannot extend the TTL. An observed backward wall-clock step invalidates the cached document.

Captured public metadata for Google, Apple and tenant-specific Microsoft Entra is under `src/test/resources/fixtures/`. Tenant-specific Entra issuers work with exact metadata comparison. The generic OAuth metadata parser remains exact. OIDC `common` and `organizations` discovery can use the explicit [fixed Entra issuer policy](oidc-issuer-policy.md); this does not loosen the generic OAuth parser. The offline Keycloak integration test covers confidential and public code flows, client credentials, refresh and revocation. A live GitHub token-endpoint probe has not been run because no OAuth app/client ID was provided; HTTP-200 error parsing uses a synthetic test response.

A discovery document whose issuer does not match the configured issuer throws a fixed `OAuthConfigurationException` with reason `ISSUER_MISMATCH`, including discovery during OAuth/OIDC completion and cached failure delivery. It is a provider/configuration failure. A mismatching issuer in the browser callback or saved flow remains a checked callback rejection. Direct metadata parse results keep their document-level mismatch reason; they do not classify a browser callback. These failures do not trigger another discovery candidate or a token POST.

`ClientCredentialsTokenSource.Builder.build()` requires a confidential client authentication strategy and rejects `none` with `IllegalArgumentException`. This local check makes no secret/key-provider call and performs no discovery or signing. Basic, POST and private-key strategies still depend on valid registration and compatible provider metadata at request time; construction does not prove remote capability.

Discovery coordinates concurrent callers and bounds refresh attempts. A valid `Retry-After` on a discovery failure can extend the shared cooldown to a maximum of ten minutes. A caller interrupted or out of time before admission consumes no discovery attempt. Cancellation after a request starts retains that attempt charge but does not install shared failure backoff; cancelling a waiter leaves the leader running. Shared discovery failures preserve fixed reason/status data through fresh exceptions, without another caller's mutable diagnostics or transport cause. Their retry hints count down with monotonic elapsed time.

An expired discovery document is not used while its replacement is being fetched. If that fetch fails, sign-in starts and discovery-based access-token validation on that node fail until a later attempt succeeds. After one failure the next attempt waits 30 seconds by default, and repeated failures wait up to five minutes. Providers that forbid caching their discovery document are fetched about once a minute, so a short outage there is noticeable. You can lower `discoveryCooldown` (minimum one second), raise `minimumTimeToLive`, give `JwtAccessTokenValidator` an explicit `jwksSource` so it needs no discovery, or configure provider metadata yourself and own its updates.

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

Local private-key checks cover Keycloak 26.7.4 and node-oidc-provider 9.12.2 with three algorithms, both audience modes and each POST role. Keycloak's endpoint audience mode rejects revocation because its accepted audience list omits that endpoint; use the default issuer mode for this provider version. Node's RS384 support is explicitly enabled in the test fixture. Its absent revocation/introspection authentication lists require trusted explicit settings matching registration. See [the local provider results](../COMPATIBILITY.md#local-private-key-client-authentication). Hosted qualification remains unproven. The selected comprehensive OIDF private-key profile and its exclusions are recorded in [COMPATIBILITY.md](../COMPATIBILITY.md#selected-comprehensive-oidf-private-key-profile). [Compiled application recipes and redacted local captures](../examples/rsa-oidc/README.md) demonstrate registration, role metadata, cache behavior and explicit endpoint compatibility.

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
| `DISCOVERY_UNAVAILABLE`, `DISCOVERY_ATTEMPT_LIMIT`, `CLIENT_ASSERTION_KEY_UNAVAILABLE` | A temporary discovery or signing-key failure before token submission keeps the grant available after the current interval. Discovery also enforces its shared cooldown. |
| `CLOCK_UNAVAILABLE` | A pre-submission clock failure preserves the grant and its current interval. If the clock is unavailable when interpreting an optional retry date, the provider outcome still applies and the client uses the polling interval. |
| `NETWORK_FAILURE` | A failure before the token request is submitted preserves the current interval. A network failure after submission doubles it. The next pending or slowdown response resumes the provider’s minimum interval, including any five-second increases. |

Each request uses the client’s normal deadline and each poll also respects the grant’s remaining monotonic lifetime.

If polling is interrupted before the token POST is submitted, another caller can resume the grant. Interruption after submission closes the grant because the provider may already have issued credentials. A successful poll releases credentials once. Device polling returns `ACCESS_DENIED` for both the standard `access_denied` and Microsoft Entra’s `authorization_declined`. The `authorization_pending`, `slow_down`, denial and `expired_token` answers are recognized on HTTP 200 and on every 4xx status: the standard status is 400, GitHub answers 200, Auth0 uses 403 and 429, and Google uses 403, 428 and 429. A response that carries an `error` never releases credentials, even with an access token beside it. Any other error code on HTTP 200, and every 5xx response, throws an exception and finishes the grant. If the grant has expired or the first permitted poll would reach or exceed its expiry, `beginDeviceAuthorizationResult` returns `DeviceAuthorizationResult.Expired`. Start a fresh request to obtain usable instructions. After instructions are issued, expiration and local cancellation are `Closed` outcomes. To stop a background UI interaction, call `grant.cancel()`. It discards the device code locally. Cancellation before transport submission prevents the token POST. A request already submitted can finish at the provider, and its response releases no credentials to the caller. The application must start another authorization to continue after cancellation.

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

The application supplies the trusted issuer, registered client ID and `signIn`. Discovery supplies the device and token endpoints. A trusted explicit configuration may supply `OidcProviderMetadata.Builder.deviceAuthorizationEndpoint`. A device-only client can omit its redirect URI. The OIDC provider metadata must still advertise the authorization endpoint, the code response type, a JWKS URI and a supported signing algorithm. Device authentication adds `openid` to the configured scopes and uses the configured resources. The provider-hosted interaction has no browser callback, application-generated nonce, PKCE verifier or authorization code. The client pins both endpoints to the original grant and checks issuer, signature, audience, subject, token times, any access-token hash and the configured ACR requirement before releasing the identity or credentials. A provider may include its own signed nonce. The client retains its digest for later session-continuity checks. An ID-token rejection consumes the grant. If the clock fails during ID-token validation after a successful token exchange, polling throws `OAuthConfigurationException` with reason `CLOCK_UNAVAILABLE`. The grant is finished and the application must start a new sign-in. A locally cancelled or expired grant releases no identity.

### Google TVs and Limited Input devices

Register Google's device client and choose a supported scope, such as `https://www.googleapis.com/auth/drive.file` for applicable Drive access. Enable `googleDeviceAuthorizationCompatibility(true)` on an `OAuthClient` configured with the issuer `https://accounts.google.com` and `ClientAuthentication.fromClientSecretPost(...)`. Discovery selects the endpoints. Set at least one scope on the client or in the request options. The Google profile checks the effective scope set before discovery and sends it with the client ID in the initial request. Polling sends the registered secret to the token endpoint.

The local provider fixtures cover Google's `verification_url`, pending and slowdown responses, and device-request quota errors. For the runnable command and the start-response mappings, see the [Java 17 CLI](../examples/device-authorization/README.md#google-device-registration) and the [compatibility registry](compatibility-modes.md#oauthclientbuildergoogledeviceauthorizationcompatibilitytrue).
