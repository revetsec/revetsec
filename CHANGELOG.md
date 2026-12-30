# Changelog

All notable changes to Revetsec are recorded in this file.

Each release gets a `## X.Y.Z (YYYY-MM-DD)` heading with Added, Changed, Fixed, Security and Migration Notes sections as needed. A released security fix names its GHSA or CVE ID when assigned; pre-release hardening without an advisory names its review. Changes that reject previously accepted insecure input, or that remove an algorithm from a default, are listed under Security (see the security-tightening policy in [COMPATIBILITY.md](COMPATIBILITY.md)).

## 1.3.0 (unreleased)

### Added

- OAuth and OpenID Connect clients can [request and use DPoP-bound credentials](docs/oauth-client.md#use-proof-bound-credentials). The OAuth issuer can [check proofs and bind tokens](docs/oauth-server-application-contracts.md#require-client-proofs).
- Applications can [coordinate delegated refresh](examples/delegated-refresh/README.md) and [require stronger authentication for one action](examples/authentication-step-up/README.md).
- The [test kit](testkit/README.md) supports proof-bound logins, SCIM requests and signed SAML POST responses. The [store kit](store-conformance/README.md) adds delegated refresh and replay-cache suites.
- The examples cover [account suspension and reactivation](examples/account-lifecycle/README.md) and [passkey signals](examples/passkeys-soklet/README.md#review-credentials-on-a-device).
- Client applications can [parse protected-resource challenges and metadata](docs/oauth-client.md#protected-resource-discovery). Discovery performs no I/O.
- [Google web and Apple native ID tokens](examples/provider-backend-tokens/README.md) have separate `BackendIdTokenValidator` profiles for a claimed login attempt.
- OAuth issuers can [share one resource](docs/oauth-server-application-contracts.md#share-a-resource-between-users-and-machines) between users and machine clients. Declare exact overlaps with `sharedResources` and use `validateCallerResult` for mixed routes.

### Security

- The 1.3.0 issuer review changed disabled-mode behavior. An explicit `dpop_jkt` at authorization or `DPoP` header on a token POST now returns `invalid_request`. Install proof-capable readers and configure issuer support before sending these requests. A `dpop_jkt` form field at the token, revocation or introspection endpoint now returns `invalid_request` whether DPoP is enabled or disabled. Version 1.2.0 ignored it and processed an otherwise valid revocation. Public refresh families need a fresh authorization to acquire a binding.
- Follow the [migration and rollback guide](docs/migration-1.3.0.md) to retain key continuity and avoid concurrent renewal during deployment.
- Before enabling sharing, prevent new user subjects equal to their own client ID on that resource and drain any ambiguous tokens and cached decisions. Conflicting existing grants end on code redemption or refresh.

## 1.2.0 (2026-12-21)

This release fixes cases where Revetsec refused valid responses from real browsers and providers, keeps applications working through short provider outages, and makes rejections easier to diagnose. Some public API and stored issuer data changed; see [Migration Notes](#migration-notes).

### Added

- OAuth and OIDC client:
  - `ClientAuthentication.fromClientAssertion` authenticates a client with an identity token that its platform issued, such as a Kubernetes service account token or a GitHub Actions token, so the application stores no client secret or private key. `ClientAssertionProvider.fromFile` reads the token file again for each request. Before the token is sent, Revetsec checks its audience, its expiry and that the endpoint is on the issuer's own origin. See [Use a platform-issued identity](docs/oauth-client.md#use-a-platform-issued-identity) and the [workload identity example](examples/workload-identity/README.md).
  - `OAuthClient.requestJwtBearerResult` sends the JWT bearer grant (RFC 7523), which Microsoft Entra ID uses for on-behalf-of calls.
  - `OAuthClient.requestTokenExchangeResult` sends an OAuth token exchange (RFC 8693). The result is an access token only when the server's `issued_token_type` says so; any other token has its own result type. See [Call another API for the user](docs/oauth-client.md#call-another-api-for-the-user).
  - `OAuthTokenRequestResult.Rejected.getClaimsChallenge()` returns the claims that Microsoft Entra ID asks for when the user must sign in again.
  - `discoveryMaximumStaleness` on the `OAuthClient`, `OidcClient` and `JwtAccessTokenValidator` builders sets how long an expired discovery document can stay in use while the provider's discovery address fails: 12 hours by default, from zero (never) to 24 hours. A `TokenIntrospectionClient` uses the setting of its `OAuthClient`. `OAuthObserver.didServeStaleMetadata` reports calls that an expired document answered because the address failed.
  - `JwtAccessTokenValidator.Builder.requiredClaimValues` requires claims to have exact string values, such as Keycloak's `typ` of `Bearer` or Amazon Cognito's `token_use` of `access`. A token without the value is rejected with `REQUIRED_CLAIM_MISMATCH`.
  - `JwksUnavailableException.getReason()` tells why a key set could not be used. For a key set that is too large or has too many keys, the message names the builder setting to raise.
  - `OidcClient.fetchUserInfoResult(OidcRefresh)` fetches UserInfo after a refresh without the original `OidcAuthentication`, so it also works after a restart. The returned subject must equal the one in the saved session reference. With the Microsoft Entra multi-tenant policy, the refresh must also have returned an ID token that the same client verified.
  - `OAuthException.Reason.USERINFO_ALGORITHM_UNSUPPORTED` reports a configured UserInfo signing algorithm that the provider does not advertise.
  - `DeviceTokenPollResult.RetryReason.SIGNING_KEYS_UNAVAILABLE` reports an OIDC device poll that sent nothing because the provider's keys could not be loaded. Polling can continue.
- APIs can accept DPoP-bound access tokens (RFC 9449), which are useless to a thief without the client's private key. `DpopAccessTokenValidator` wraps your `JwtAccessTokenValidator` or `TokenIntrospectionClient` and checks the token, the proof in the `DPoP` header and the binding between them. Each proof works once: `InMemoryDpopReplayCache` covers one process, and `DpopReplayCache` is the interface for storage shared by several nodes. Proofs signed with ES256 are accepted by default. See the [guide](https://www.revetsec.com/docs/protect-an-api#accept-dpop-bound-tokens).
  - `DpopChallenge` and `DpopError` build the `WWW-Authenticate` header and the status for a refused request.
  - `ProtectedResourceMetadata.Builder.dpopSigningAlgorithmsSupported` and `dpopBoundAccessTokensRequired` tell clients what your API expects. They enforce nothing.
  - Keycloak marks its bound tokens with another `typ` value than its bearer tokens. The [compatibility guide](docs/compatibility-modes.md) shows the setting.
  - Revetsec issues no DPoP nonces. Its OAuth issuer does not issue bound tokens, and its OAuth client sends no proofs.
- The OAuth issuer can give [machine clients tokens for themselves](docs/oauth-server-application-contracts.md#issue-tokens-to-machine-clients), with the `client_credentials` grant. The [SCIM guide](docs/scim-client-credentials.md) shows the setup for provisioning services that request tokens with a client ID and secret. It has not been tested with Microsoft Entra ID or Okta.
  - `clientCredentialsResources(...)` turns the grant on and names the resources and scopes. A resource serves users or machines, never both.
  - `validateClientAccessTokenResult(...)` checks a machine's token online and returns its client ID. Neither this method nor `validateAccessTokenResult(...)` accepts the other kind of token.
  - Every online check reads the current client registration. Removing the client, its permission, resource or a scope refuses its tokens from the next use. They work again if you restore the registration before they expire, unless you also change its configuration version. `revokeAllGrants()` ends them for good.
  - `clientAccessTokenLifetime(...)` accepts 5 minutes to 6 hours; the default is 90 minutes. Signing keys must stay published for at least that long after their last use.
  - A machine can revoke its own token, and introspection reports machine tokens for their own resources.
  - `OAuthServerObserver.Endpoint.CLIENT_ACCESS_TOKEN_VALIDATION` and three `ConfigurationDiagnostic` codes cover the new operation and settings.
- The OAuth issuer supports [enterprise-managed authorization](docs/enterprise-managed-authorization.md) (Identity Assertion JWT Authorization Grant, ID-JAG). A customer's identity provider vouches for a user, and a confidential client exchanges that assertion for an access token without a browser. The [self-issued example](examples/self-issued/README.md#access-without-a-browser) runs the whole path. It has not been tested with an identity provider's product.
  - It is off until you set `identityAssertionPolicy(...)`. Your `OAuthIdentityAssertionAuthorizer` decides which identity providers it trusts and what each user may do. Revetsec compares the issuer and tenant that you stored with the assertion exactly.
  - Each assertion works once and gives a token for one resource, without a refresh token.
  - To end access, withdraw the connection or disable the account first, then revoke. A request that is already running then gets no token either.
  - It follows draft-06 of an IETF draft. A later release may change it together with the draft.
- OAuth issuer clients can [authenticate with their own key](docs/oauth-server-application-contracts.md#authenticate-clients-with-their-own-key) (`private_key_jwt`) at the token and revocation endpoints.
  - Select the algorithms with `clientAssertionAlgorithms(...)`. By default none is selected, and the issuer neither accepts nor advertises the method. Read [what to check first](docs/oauth-server-application-contracts.md#before-you-turn-it-on): clients such as Claude may use another client ID with an issuer that offers it.
  - Register a client's keys with `OAuthServerClientAuthentication.fromJwksSource(...)`. A client with a metadata document can publish its keys in the document or at an address on the same origin as its client ID.
  - Each assertion works once, for at most one hour, and only with exactly your issuer identifier as its audience. Sending the same request twice does not end the grant.
  - `OAuthServerObserver.didRejectAssertion` reports why a client assertion or an identity assertion was refused. The client gets only the ordinary error.
- OAuth issuer: a confidential client can send its secret in the form body (`client_secret_post`) at the token and revocation endpoints, as an alternative to HTTP Basic. The metadata advertises both. Introspection still accepts Basic only.
- OAuth issuer: you can [withdraw a compromised signing key](docs/oauth-server-key-lifecycle.md#replace-a-compromised-signing-key) at once. List its ID in `OAuthIssuerKeySnapshot.Builder.compromisedKeyIds(...)` in the generation that stops publishing it. The issuer then refuses tokens signed with that key, and a standby key that is already published keeps issuing.
- OAuth issuer: `refreshTokenGracePeriod(...)` lets a client repeat a refresh whose response it lost, or that it sent twice at once, without ending the grant. Within the period, 30 seconds by default and at most 60, the refresh token that the current one replaced gets a new pair and retires the current one. Any other used refresh token still ends the grant. Set the period to zero to end the grant on every reuse, as 1.1.0 did. See [Refresh tokens](docs/oauth-server-application-contracts.md#rotate-refresh-credentials).
- SAML:
  - `getUntrustedIssuer()` on `SamlPostBindingMessage` and `SamlRedirectBindingMessage` helps an application that serves several identity providers from one URL to look up the connection. The value is unauthenticated, and validation still checks the signature, issuer and pending request. See [how to choose the connection](docs/saml-sp.md#choosing-the-connection).
  - Refused IdP metadata now says why. `SamlIdentityProviderMetadataResult.Rejected.getReason()` returns a fixed value such as `EXPIRED`, `ENTITY_NOT_FOUND` or `SIGNATURE_REFUSED` that contains nothing from the document.
  - `SamlIdentityProviderMetadata.getDroppedEndpoints()` lists the sign-on and logout endpoints in the metadata that cannot be used, and why.
- SCIM: `ScimCompatibilityFeature.ENTERPRISE_MANAGER_SHAPES`, `ROLE_DISPLAY_NAME_IGNORED` and `TOP_LEVEL_EXTENSION_NULLS_IGNORED`, all part of the Microsoft Entra ID preset.
- Passkeys:
  - `WebAuthnRelyingParty.withLocalhostForDevelopment()` runs passkeys at `http://localhost` without a certificate. Plain HTTP is accepted only at that exact host.
  - `WebAuthnRegistrationMode.PASSKEY_UPGRADE` lets a supporting browser save a passkey after a password sign-in without a prompt. The guide and the passkey example show the protections that this needs: all factors first, a message to the account owner, and a passkey review after a password reset.
  - `WebAuthnRegistrationMode.SECURITY_KEY` registers a security key as a second factor after a password. `beginSecondFactorResult` and `completeSecondFactorResult` check it. Such a key can never complete a passkey sign-in or a reauthentication.
  - `WebAuthnAuthentication.isUserVerificationEstablished()` tells the application when to ask for another factor after a sign-in, because the passkey was created or imported without user verification. `WebAuthnRelyingParty.toSealedSignIn` turns that sign-in into text that the application keeps until the other factor arrives, also on another node. The text opens for ten minutes and only with the same browser binding. `establishUserVerificationResult` finishes the sign-in after the other factor was verified.
  - After a passkey sign-in, pass the sealed sign-in to `beginSecondFactorResult` and `completeSecondFactorResult` to check a security key as the other factor. These methods refuse the passkey that just signed in, and a passkey that was removed meanwhile.
  - Second-factor requests name the transports that the browser reported when the credential was registered.
  - New rejection reasons include `CREDENTIAL_IS_FIRST_FACTOR`, `CREDENTIAL_LIMIT_REACHED`, `CREDENTIAL_SECOND_FACTOR_ONLY`, `PUBLIC_KEY_NOT_SUPPORTED`, `SIGN_IN_NOT_PENDING` and `USER_VERIFICATION_NOT_ESTABLISHED`.
- Passkeys and authenticator apps from another library, with a [guide](https://www.revetsec.com/docs/move-passkeys-and-authenticators) that describes the whole change:
  - `WebAuthnRelyingParty.importCredentialResult` imports an existing passkey or security key, so that users do not have to register again. Each import states whether the credential may sign in alone (`PASSKEY`) or only follow a password (`SECURITY_KEY`). An import never replaces a credential and never brings back a removed one. ES256, Ed25519 and RS256 keys are supported.
  - `TotpAuthenticator.importFactorResult` imports an existing TOTP secret as raw bytes or Base32 text. Secrets have 16 to 64 bytes; `allowShortSecret(true)` accepts the 80-bit secrets that some systems issued. An imported factor has no recovery codes until you rotate its batch.
- Passwords: `PasswordWorkGate.fromInMemoryLimits(maximumConcurrentCalls, maximumMemoryKiB, maximumWait, maximumWaitingCalls)` lets password calls wait for capacity instead of failing at once when the gate is full. Waiting calls hold their request threads, so keep rate limits in front of the gate. The two-argument factory still refuses at once.
- The store conformance kit checks that an OAuth issuer store accepts every record kind, and that only one of two simultaneous uses of a one-use assertion wins.
- A test kit for applications, `com.revetsec:revetsec-testkit`. Use it in test scope only. See the [test kit guide](testkit/README.md).
  - `FakeOidcProvider` is an OpenID provider that runs inside a test, so you can test sign-in, refresh, back-channel logout and API authorization without an identity provider, a socket or weaker settings. It also answers token exchange and the JWT bearer grant for access tokens that it issued itself, and `failRequests` can add members such as Entra's `claims` to an error. `issueIdentityAssertion` lets it play a customer's identity provider for a test of your own OAuth issuer.
  - `VirtualPasskeyDevice` plays a browser with a synced password manager or a security key. It answers registration, sign-in, reauthentication and second-factor requests, and refuses malformed options and another site's relying party ID with the browser's error name.
- [Provider Samples](docs/provider-samples.md) lists the providers whose message shapes the test suite covers, with the settings or preset each one needs and the messages that Revetsec refuses on purpose.

### Changed

- OAuth and OIDC client:
  - `DeviceTokenPollResult.RetryReason.CLIENT_ASSERTION_KEY_UNAVAILABLE` is now `CLIENT_ASSERTION_UNAVAILABLE`. It also covers a platform-issued assertion that is missing or expired.
  - `TokenRequestOptions.additionalParameters` refuses the parameters that the new grants set themselves: `assertion`, `subject_token`, `subject_token_type`, `actor_token`, `actor_token_type` and `requested_token_type`.
  - Sign-in, device polling, introspection and discovery-based access-token validation keep working while a provider's discovery address is unreachable or answers 429 or 5xx. The last validated document stays in use for up to 12 hours after it expires, so an endpoint that the provider moves during such an outage is followed late, by at most that time. Any other answer, such as a 403, a redirect or a document that fails a check, drops the document at once. `warmUp()` still fails when no current document can be fetched. Set `discoveryMaximumStaleness(Duration.ZERO)` for the earlier behavior.
  - `OidcClient.refreshResult` no longer loses the replacement refresh token when the provider accepted the refresh but the client could not accept the response. The new outcome `OidcRefreshResult.Unverified` means that the ID token could not be checked, for example because its signing key could not be loaded: store its refresh token, do not extend the session, and refresh again later. `OidcRefreshResult.Rejected` has `getRefreshTokenToRevoke()`, so that the application can revoke the refused grant. Do not refresh with that token. A `JwksUnavailableException` from this method now always means that the refresh token was not sent.
  - `UNTYPED_ACCESS_TOKENS` needs a required claim, or a required claim value, that OpenID Connect ID tokens do not carry. Naming only a standard ID-token claim such as `azp` no longer builds, and naming only `client_id` still does not. The [compatibility guide](docs/compatibility-modes.md) lists the setting for Okta, Keycloak, Microsoft Entra ID and Amazon Cognito.
  - `warmUp()` on `RemoteJwksSource`, `OidcClient` and `JwtAccessTokenValidator` fails with `JwksUnavailableException.Reason.NO_USABLE_KEY` when the provider's key set has no key that can be used. For `OidcClient` and `JwtAccessTokenValidator`, a key must fit an algorithm that you allow. Token validation is unchanged.
  - The default key set limits are 1 MiB and 500 keys, up from 256 KiB and 100 keys, so Microsoft Bot Framework's key set loads without extra settings. The maximums are unchanged.
  - When a provider advertises none of the ID-token algorithms that an OIDC client allows, the operation fails with `ID_TOKEN_ALGORITHM_UNSUPPORTED` instead of `METADATA_INVALID`.
- OAuth issuer:
  - `OAuthClientMetadataAddressResolver` is now called `OAuthServerAddressResolver`, because it also resolves the hosts of identity providers.
  - With `clientAssertionAlgorithms(...)` set, a client whose metadata document supports `private_key_jwt` and a selected algorithm must use its key, even if the document also allows `none`.
  - An issuer that serves only machine clients needs no authorization endpoint, grant policy or `resources(...)`. Its metadata leaves out everything that belongs to browser sign-in.
  - An access token that could not be sent back to your revocation or introspection endpoint within `maximumRequestBodyBytes` is not issued. The request fails with `CONFIGURATION_INVALID`, and nothing is stored or used up. The default of 16 KiB leaves ample room for ordinary tokens.
  - `introspectionResult` no longer needs the `resource` parameter when the calling client may check exactly one of the issuer's resources. A client that may check several resources must name one.
  - A client ID has one role. `OAuthServerClientRegistration.Builder.build()` refuses a registration that can both get tokens and introspect them. Register such a program twice, with different secrets.
  - A request with more than one kind of client authentication receives 400 `invalid_request` before the client is looked up. Before, HTTP Basic together with a client assertion received `invalid_client`.
  - The authorization endpoint answers `invalid_client` for a registered client that may not use authorization codes, the same as for an unknown client ID. Your application still receives the reason `UNAUTHORIZED_CLIENT`.
  - A refresh no longer reads the record of the original authorization code. The grant holds the redirect URI instead.
  - The issuer guide asks operators not to log the request bodies of the token and revocation endpoints, and explains that a slow client-secret verifier shows which client IDs exist.
  - You can edit a client registration, and a client can edit its metadata document, while its users are signed in. Pending sign-ins, codes and refresh tokens continue as long as the current version still permits what the user approved: the redirect URI, the grant type, the resource and the scopes. Before, any such edit, even an added redirect URI, refused them all. Withdrawing one of these refuses the codes and refresh tokens without ending the grant. A public client can never continue a grant of a confidential one. Change `configurationVersion` when every user of a client must authorize again.
  - Revocation by a public client no longer fetches its metadata document, and a client can revoke its tokens after it was edited. Before, revocation could answer 200 without revoking, or fail while the client's website was down. A confidential client must still authenticate. One that uses a key from its metadata document needs the document and the key for that, so after it drops the key, only `revokeGrant`, `revokeSubject` or `revokeAllGrants` ends its grants. Anyone who holds a token of a public client can end its grant, but gains no access.
  - Raising `accessTokenLifetime`, `clockSkew`, `totalDeadline` or `publicMetadataHttpCacheMaxAge` no longer revokes existing grants at their next refresh. A grant keeps the limits it stored at first code redemption. Close to the grant's absolute expiry an access token can be shorter; when fewer than 30 seconds would be left, the refresh is refused with `invalid_grant` and the grant is not changed.
  - `OAuthServerException.Reason` is more specific. `REFRESH_REUSE`, `PKCE_MISMATCH`, `UNKNOWN_CLIENT`, `REDIRECT_NOT_TRUSTED`, `PKCE_REQUIRED` and `INTERACTION_REUSED` now reach the result and `OAuthServerObserver.didRejectEndpoint`. They were `INVALID_GRANT`, `INVALID_CLIENT` or `MALFORMED_REQUEST` before. The HTTP responses are unchanged.
  - A configuration with two `http` or `https` resources that differ only in the letter case of the scheme or host, a default port, or an empty path instead of `/` is refused. An example is `https://mcp.example.com` and `https://mcp.example.com/`.
- Passkeys:
  - `completeAuthenticationResult` accepts only sign-in ceremonies. Use `completeReauthenticationResult` for a sensitive action.
  - A response for another completion method, account or action purpose is rejected before anything is written, and its ceremony stays pending. Before, a mismatched reauthentication could use up its ceremony.
  - Registration for an account that has reached its credential limit returns `Rejected` with `CREDENTIAL_LIMIT_REACHED`. Before, it returned `Unavailable`.
  - A refused operation now reports why. `WebAuthnRejectionReason` has specific reasons, such as `ORIGIN_NOT_ALLOWED`, `USER_NOT_VERIFIED`, `CEREMONY_NOT_PENDING` and `CREDENTIAL_UNKNOWN`. The reason names the first check that failed. Use it in server logs and metrics, and do not send it to the browser, because it can reveal whether a credential or an account exists.
- SAML:
  - `AES_CBC_ENCRYPTION` also applies to an encrypted NameID in a signed logout request. CBC stays refused without this per-IdP setting.
  - `SamlIdentityProvider.Builder.build()` names the endpoint that is wrong. Before, an invalid logout URL was reported as a missing sign-on endpoint.
- SCIM:
  - A PATCH `replace` whose path ends at a value filter, such as `addresses[type eq "work"]`, replaces each matching value as RFC 7644 section 3.5.2.3 describes. Before, it merged the new object into the old one and left old fields behind. Read-only and immutable sub-attributes stay, and so does an omitted sub-attribute that the filter fixes by equality, here `type`. An omitted `primary` is dropped. To change some fields and keep the rest, use `add` with the same path or name the field, as in `addresses[type eq "work"].locality`.
  - Full evaluation of group changes accepts larger groups at the unchanged default work limit. The [SCIM server guide](docs/scim-server-primitives.md#group-sizes-at-the-default-limits) lists approximate sizes and explains when to call `reduceMembershipPatchResult` first.
- A stored TOTP account can hold an imported secret of 10 to 64 bytes. New enrollments still use 20 bytes.
- Examples and guides:
  - The Soklet passkeys example runs at `http://localhost` by default and adds a password sign-in, automatic passkeys, a security key as second factor and a password reset with a passkey review.
  - The local-first logout example needs a `StateSealer`. Give every node a sealer with the same keys.
  - The barebones OIDC and Soklet passkeys examples use the test kit in their tests. Building the examples from source now needs the kit installed as well as core.
  - The password guide shows how to hide whether an account exists. The issuer guide lists the redirect options that common MCP clients need. The compatibility policy lists the JDK modules that an application with its own `module-info.java` must require.

### Fixed

- Passkeys:
  - Registration works in Safari, in browsers on iPhone and iPad, and in other browsers that do not report whether the new passkey is discoverable. Extension results that Revetsec did not request are ignored. A registration that the browser reports as not discoverable (`rk: false`) is still refused.
  - Sign-in and reauthentication accept Safari responses from a hardware security key (`appid: false`) and responses without `clientExtensionResults`. `appid: true` is still refused, and the signed RP ID hash must still match.
- OAuth and OIDC client:
  - A token response with an empty `scope`, which GitHub Apps send, is accepted. `getGrantedScopes()` returns an empty set for it and does not fall back to the requested scopes. A `scope` sent as a JSON array, as Twitch does, is accepted too, and `getScope()` returns the names joined with a space.
  - An OAuth error that a provider sends with HTTP 200, as GitHub and Slack do for a dead code or refresh token, is returned as a rejected result with status 200. Before, the result methods threw an exception. A response that carries both an error and a token is still refused.
  - Device sign-in works with GitHub. Pending, slow-down, denied and expired answers are recognized on HTTP 200 and every 4xx status, for OAuth and OIDC device grants.
  - OIDC sign-in, refresh and device polling load the provider's keys before they send the code, refresh token or device code, unless usable keys are cached. A key set that cannot be loaded no longer costs the one-time credential.
  - `OAuthClient`, `TokenIntrospectionClient` and `JwtAccessTokenValidator` find the discovery document of providers that answer 400, 401, 403 or another 4xx status at the RFC 8414 address. Every 4xx except 429 now moves on to the next well-known address. A document from a later address cannot remove the `iss` callback check or the pushed-authorization requirement that the previous document announced, until 24 hours after that document expired.
  - Providers that do not advertise RS256, such as NHS login, Globus, Roblox and Logto, work once the client allows the algorithm they use. Repeated names in a provider's signing-algorithm lists are ignored, and an empty UserInfo algorithm list counts as absent.
  - With `UNTYPED_ACCESS_TOKENS`, a user's access token that carries `auth_time` is accepted, as Okta and Keycloak send by default. Tokens with `nonce`, `at_hash` or `c_hash` are still refused.
  - A refreshed ID token may carry a later `auth_time` than the original, as Keycloak sends after the user signs in again in another application. An earlier one is still refused, and so is one that the original ID token did not have. A later value is not proof of a step-up in your application.
  - `JwtAccessTokenValidator` accepts a `scope` claim that is a JSON array of scope names, which Cloud Foundry UAA sends. Read the [note on UAA](docs/compatibility-modes.md) before you accept its tokens: a user's access token has no claim that separates it from an ID token.
  - A token with a `jku` or `x5u` header, which UAA also sends, is validated with the configured keys. Both headers are ignored: Revetsec never fetches them or uses them to choose a key. An embedded `jwk` is still refused.
  - JSON responses and key sets labeled with a charset other than UTF-8 are accepted. The label is ignored, and the body must still be valid UTF-8.
  - When the caller that renews a client-credentials token or fetches resource-server metadata is interrupted or runs out of time, waiting callers start an attempt of their own instead of failing with it. A slow discovery lookup that tries several well-known addresses is no longer abandoned while it is still within its deadline.
- Key sets:
  - RSA keys whose modulus starts with one zero sign byte are usable, as CILogon, Zoho and some PayPal keys publish them. Their thumbprint is the same as for the minimal encoding.
  - Keys whose `x5c` certificate is wrapped into lines, as ID.me publishes them, are usable. The certificate must still hold the same key.
- OAuth issuer:
  - An empty `resource` parameter at the introspection and revocation endpoints means the same as none. Before, a revocation request with an empty `resource` was answered with 200 but revoked nothing.
  - A sign-in whose grant would not fit into `maximumStoreRecordBytes` is refused, at the latest when the user approves it, with the reason `MALFORMED_REQUEST`. Before, a long user ID together with a long redirect URI or scope list could produce a code that failed with `STORE_CORRUPT` at every exchange.
  - A confidential client that uses HTTP Basic and also sends its own `client_id` in the form body, as the official MCP Python SDK does, is accepted. A different or empty body `client_id` now receives 400 `invalid_request`; before, it received 401 `invalid_client`.
  - An empty `scope` in an authorization request or refresh counts as omitted. A code exchange that sends `scope` is accepted, and the approved scopes apply.
  - For a resource without a path, a client may name `https://mcp.example.com` or `https://mcp.example.com/`, as URL libraries add the slash. Tokens and introspection always use the spelling that you configured.
  - Sign-in no longer fails until the cache expires after a client edited its metadata document between the consent page and the code exchange.
  - Raising `clockSkew`, or an `accessTokenLifetime` with a fraction of a second, no longer makes valid tokens fail validation, introspection and revocation with `STORE_CORRUPT`.
- SAML:
  - `SamlServiceProvider.acceptLogoutRequestResult` accepts an IdP-initiated logout request whose NameID is encrypted, over the Redirect and POST bindings, when the SP has decryption credentials. Shibboleth IdP encrypts this NameID by default. An SP without a decryption credential still refuses it.
  - IdP-initiated login accepts a response whose `RelayState` field is present but empty, which Okta sends. A nonempty `RelayState` is still refused there.
  - Metadata with an unusable logout endpoint, for example over plain HTTP or with its own `RelayState` parameter, is accepted without that endpoint. Plain HTTP is still never used, and metadata without a usable HTTPS sign-on endpoint is still refused. When metadata lists several endpoints for one binding, the first usable one applies.
  - An IdP can list up to 2,048 identifier scopes. The limit was 32.
  - Federation metadata with `md:Extensions` at the start of a group, or with groups inside groups, is accepted. The expected entity ID must still match exactly one entity, and every group that contains it must still be valid.
  - A logout request's `NotOnOrAfter` gets the configured clock skew, as its issue time already did.
- SCIM, with the Microsoft Entra ID preset:
  - Entra's default request to disable a user, which sends `active` as the string `"False"`, is accepted. `BOOLEAN_STRINGS` now accepts `"true"` and `"false"` in any ASCII letter case wherever the schema type is Boolean.
  - A PATCH that sets a phone number or address field the user does not have yet creates it. Before, the whole request failed with `noTarget`. `PATCH_VALUE_PATH_UPSERT` covers `phoneNumbers[type eq "..."].value` and the text fields of `addresses[type eq "..."]` as well as emails, and never creates roles, entitlements or group members.
  - The manager shapes in Microsoft's SCIM tutorial are accepted for the standard Enterprise User extension: the manager's ID as a string, an array holding one manager object, and the PATCH path `manager` without its schema URI when nothing else defines that name. An empty string, or an object with an empty `value`, removes the manager. No other attribute accepts these shapes.
  - A role that carries the undeclared `displayName`, as in Microsoft's app role example, is accepted and the display name is ignored. The role must have a nonempty `value`, which is what names it.
  - A create or replacement request with `"department": null` or `"manager": null` at the top level, as in Microsoft's documented example, is accepted and the null is ignored. `TOP_LEVEL_EXTENSION_NULLS_IGNORED` covers only names that a registered extension declares. A value other than null is still refused there.
- SCIM groups:
  - With the Okta preset, `reduceMembershipPatchResult` handles the `display` that Okta sends with each added member. Before, every such request required full evaluation of the group. The observer reports `PATCH_GROUP_MEMBER_DISPLAY_IGNORED`.
  - A PATCH that removes many members one operation at a time works on large groups. Before, 50 removals failed with 413 on groups of about 900 members at the default limits.
  - Groups whose member IDs are time-ordered, such as UUIDv7, have the same size limits as groups with random IDs. Before, the limit was as little as a third as high.
- Examples and Servlet recipes:
  - Cookies from other applications on the same host, such as Google's `g_state`, no longer make a request fail or sign the user out. The example HTTPS proxy configurations forward such cookies too, and the Caddyfile that the passkey example generates now loads.
  - The Microsoft Entra ID login example, the barebones example and the Servlet OIDC recipes no longer require the provider to advertise PKCE. They still send an S256 challenge on every login.
  - Sign-in with `response_mode=form_post` works when the provider's page sends `Origin: null`, as Keycloak does by default.
  - Starting a new sign-in replaces one that the user left unfinished, in the barebones OIDC example, the Playground and the Servlet OIDC and SAML recipes. Before, they answered 409 until the first attempt expired.
  - The provider-token example and the Servlet OIDC, SAML, resource-server and SCIM directory recipes use the library's default clock skew. Before, a host clock one second behind the provider's refused valid sign-ins.
  - The local-first logout example returns to the application in Chromium, accepts the CSRF value as a form field, and can finish on another node or after a restart when the nodes share the pending store and the sealing key.
  - The self-issued MCP example accepts the loopback redirects of Claude Code, Codex, Cursor, Visual Studio Code and Zed, and starts with a client registered at `http://localhost`.

### Migration Notes

- Issuer interactions, codes, grants and refresh tokens that 1.1.0 stored are refused. Start with a new issuer namespace; users must authorize again.
- OAuth issuer stores have two new record kinds, `CONSUMED_ASSERTION` and `CLIENT_ACCESS_TOKEN`. A database schema that lists the kinds must accept them; the PostgreSQL examples do.
- Rename `OAuthClientMetadataAddressResolver` to `OAuthServerAddressResolver`. Its method is unchanged.
- A registration with `introspectionResources(...)` that can also get tokens no longer builds. Register the program twice, with different client IDs and secrets, and set `authorizationCodePermitted(false)` on the registration that introspects.
- An issuer no longer builds with two resources that differ only in the letter case of the scheme or host, a default port, or an empty path instead of `/`. Keep one spelling.
- `OAuthAuthorizationServer.getAuthorizationEndpoint()` returns an `Optional`, because an issuer that serves only machine clients has none.
- Active passkeys and credential indexes use new record versions. While old active records remain, sign-in with such a passkey and registration, listing, removal and disabling for its account return `Unavailable`. Users must register again. Stop the old writers before either reset.
  - With a new `credentialNamespace`, disable every previously disabled account again before serving requests.
  - To preserve account fences in the same namespace, remove the `CREDENTIAL` and `ACCOUNT_CREDENTIAL_INDEX` rows offline and keep all other rows.
  - **Both resets lose the history of removed credential IDs.** Version 2 removal markers still work, but they share the `CREDENTIAL` kind with active credentials. Before importing anything, reconcile a current inventory against all removals. Exclude removed IDs and do not replay an old export. If you cannot verify the inventory, require fresh registration.
- Version 1.1.0 reads only 20-byte TOTP secrets. Update every node before the first import of a secret with another length.
- `SamlIdentityProviderMetadataResult.Rejected` is a class instead of an enum, so `Rejected.INSTANCE` no longer exists. Use `instanceof` and `getReason()`.
- A `JwtAccessTokenValidator` with `UNTYPED_ACCESS_TOKENS` no longer builds if it requires only standard ID-token claims, such as `azp`. Require a claim, or a claim value, that your provider puts only in access tokens; the [compatibility guide](docs/compatibility-modes.md) lists some.
- Rename `DeviceTokenPollResult.RetryReason.CLIENT_ASSERTION_KEY_UNAVAILABLE` to `CLIENT_ASSERTION_UNAVAILABLE`.
- `OidcClient.fetchUserInfoResult(OidcAuthentication, OidcRefresh)` is removed. Use `fetchUserInfoResult(OidcRefresh)`.
- `OidcRefreshResult` has a new outcome, `Unverified`. Handle it wherever you handle the other outcomes of a refresh.
- `WebAuthnAuthentication.Kind`, `getKind()` and `getActionPurpose()` are removed, because `completeAuthenticationResult` only returns sign-ins.
- `WebAuthnRejectionReason.REJECTED` is removed. Handle the specific reasons, or treat every rejection the same way.
- A SCIM PATCH `replace` whose path ends at a value filter now removes the stored sub-attributes that the request leaves out. If a provisioning client of yours sends such a request and relies on the old merge, change it to use `add` with the same path, or to name each field.
- `ScimCompatibilityFeature.COMPLEX_VALUE_AS_SCALAR` is removed. Use `ENTERPRISE_MANAGER_SHAPES`, which covers more shapes of the same attribute.

## 1.1.0 (2026-11-30)

### Added

- OAuth and OIDC browser clients support [pushed authorization requests (PAR)](docs/oauth-client.md#pushed-authorization-requests). The typed start result distinguishes a prepared redirect, provider rejection, validation failure, and unavailability. Applications can check how long a pushed reference has left after saving pending state.
- OIDC clients support [provider-hosted signup](docs/oidc-flow-assurance.md#provider-hosted-signup) with providers that advertise the `create` prompt. A malformed optional signup or back-channel logout advertisement leaves other sign-in flows available. Checked OAuth and OIDC callback errors return the original application data, including after a user declines consent.
- OAuth clients support [device authorization](examples/device-authorization/README.md), including Auth0 polling responses and an opt-in Google device profile. OIDC clients can obtain a verified identity from a provider that issues ID tokens for device grants.
- OIDC relying parties can verify [Back-Channel Logout](docs/oidc-logout.md#receive-a-provider-initiated-logout) and require a signed provider session ID at sign-in. The Soklet and Servlet adapters handle the HTTP request and acknowledgement. The [PostgreSQL example](examples/postgresql-backchannel-logout/README.md) coordinates logout deliveries with overlapping logins.
- SAML service providers can require persistent subject NameIDs and [rotate approved IdP metadata](examples/saml-metadata-rollover/README.md) while running. Rollover enforces expiry and acquisition age and exposes the provider's refresh hint.
- The [JUnit store conformance kit](store-conformance/README.md) tests WebAuthn, TOTP, OAuth issuer, and pending login stores on the classpath or module path. WebAuthn and TOTP coverage includes concurrent conditional writes and controlled-authority tests for outages and generation changes.
- A [post-quantum guide](docs/post-quantum.md) explains which Revetsec features rely on public-key algorithms that a future quantum computer could break. It covers hybrid TLS key exchange in capable Java runtimes and at the application's TLS edge, and describes what is planned.
- JWS signing and verification support [ML-DSA](docs/post-quantum.md#sign-and-verify-jwts-with-ml-dsa) (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`; RFC 9964) on Java runtimes that provide it.
  - Validators accept ML-DSA only after the application names it in `allowedAlgorithms` or `idTokenSigningAlgorithms`.
  - Building one on a runtime without the named parameter set, or an `OidcClient` whose `idTokenSigningAlgorithms` names an ML-DSA algorithm on a runtime without SHAKE256-512, throws `IllegalStateException`; Revetsec never substitutes another algorithm.
  - Key sets load `AKP` keys that name their algorithm.
  - A new factory, `JwsSigner.fromMlDsaKeyPair`, returns the same reusable signer type, with a checked public-key snapshot. Its signatures are hedged: each operation passes the provider the signer's own `SecureRandom`. With the JDK's or Bouncy Castle's provider, the two tested, signing the same claims twice gives different tokens; a provider that ignores the supplied randomness and has none of its own would still sign deterministically.
  - Published keys (`PublishedJwk`) can be ML-DSA keys, with a required algorithm. Publishing needs no ML-DSA support in the runtime.
  - ML-DSA ID-token `at_hash` and `c_hash` use SHAKE256.
  - Defaults, client-assertion algorithms and the RS256 OAuth issuer are unchanged.

  See [supported algorithms](docs/supported-algorithms.md).
- A new skip reason, `JwkSkipReason.UNAVAILABLE_ALGORITHM`, reports a key whose algorithm Revetsec supports but the Java runtime cannot use.

### Changed

- On Java runtimes that provide ML-DSA, key sets keep valid `AKP` keys: `Jwks.getKeys()` can include them, and `Jwk.getKeyType()` can return `AKP`. They verify only tokens whose algorithm the application allows. Key sets no longer skip every `AKP` key as `UNSUPPORTED_KEY_TYPE`; any other `AKP` key is skipped by the first rule it breaks:

  | Rule broken | Skip reason |
  |---|---|
  | A `priv` member | `PRIVATE_KEY_MEMBERS` |
  | An `alg` that names an unknown algorithm | `UNSUPPORTED_ALGORITHM` |
  | An `alg` that names an algorithm other than ML-DSA | `ALGORITHM_MISMATCH` |
  | Missing `alg`, or a `pub` of the wrong length | `MALFORMED_KEY` |
  | At least half of the packed `t1` coefficients within 63 of 0, 512 or 1,023 | `WEAK_KEY` |
  | A runtime without the key's parameter set, or one that decodes the key differently | `UNAVAILABLE_ALGORITHM` |

### Fixed

- OAuth client-credentials discovery accepts a provider with only a token endpoint. Browser authorization reports invalid metadata when discovery supplies no browser endpoint. OAuth recognizes resource-indicator errors as `INVALID_TARGET`.
- OAuth, OIDC and protected-resource discovery bound cached metadata by elapsed time across wall-clock changes. Login discovery can recover immediately from a local clock failure. One caller's discovery timeout no longer imposes its own failure on another caller with time remaining.
- Provider errors retain their HTTP status when a clock failure prevents parsing a retry date. Cached discovery, client-credentials and UserInfo failures report the remaining retry delay. Client-credentials renewal honors the provider's bounded delay, the caller's deadline and the token's original lifetime.
- OIDC ID-token and UserInfo validation report clock outages explicitly. UserInfo checks access-token lifetime at submission. OAuth callbacks and SAML browser starts recheck pending-state lifetime across application or store calls. OAuth and OIDC callbacks allow up to five seconds of clock difference between nodes when checking creation time. The original expiry still applies.
- SAML login rechecks assertion expiry after replay admission and before releasing the result. The metadata parser accepts SAML 2.0 alongside other advertised protocols.
- SCIM cursor pages check the supplied total against the returned page and continuation. The Playground sorts missing SCIM attributes last in ascending order and first in descending order.
- The OIDC and SAML examples keep delayed callbacks from clearing a newer login, check session lifetimes before setting cookies, and enforce their configured navigation and form-post origins. The SAML Playground caps local sessions at the assertion's session expiry.
- OAuth and OIDC client construction defers secure-random initialization until first use.

### Security

- OIDC ID-token validation rejects tokens carrying an `events` claim. Sign-in, refresh and back-channel logout validate supplied session identifiers consistently. A refresh can omit the identifier and retain the original session binding.
- OAuth and OIDC browser starts reject fixed provider endpoint parameters that override request or response-mode settings. Browser callbacks reject an authorization endpoint withdrawn during the flow.
- SAML connection setup and metadata rollover validate every configured IdP signing key against the verifier's supported key parameters. SSO and logout endpoints require valid port numbers. These changes are covered by the 1.1.0 pre-release review.

### Migration Notes

- Replace `TokenResponse.getReceivedAt()` with `getRequestStartedAt()` and recompile callers before upgrading. Existing binaries that invoke the old method fail at runtime. Token expiry is measured from request submission.
- Route provider logout tokens to the back-channel endpoint. A supplied `sid` must be a nonempty printable ASCII string. Refresh rejects a changed or newly introduced `sid`. Require fresh sign-in for stored references containing a previously accepted malformed value.
- Check every SAML IdP signing key before upgrading. One unsupported key rejects the connection, even if it also contains valid keys. RSA requires a 2048–16384-bit modulus and an odd exponent of at least 65537. EC supports P-256, P-384 and P-521. Upgrade callback readers before enabling persistent NameIDs.
- For individual SCIM resource-type discovery, look up the advertised ID. The name is the lookup key only when that type has no explicit ID. Registrations must have distinct effective lookup keys.
- Token-only OAuth metadata is valid for client credentials. For an optional browser endpoint, use `getBrowserAuthorizationEndpoint()`. The legacy `getAuthorizationEndpoint()` accessor requires that endpoint to exist.
- To accept ML-DSA-signed tokens, run on a Java runtime that provides ML-DSA, and add the algorithm to `allowedAlgorithms`, or to `idTokenSigningAlgorithms` for OIDC. Keep current algorithms allowed until every issuer you trust has moved.
- An allowlist derived from every `JwsAlgorithm` constant, such as a filtered `JwsAlgorithm.values()` or `EnumSet.complementOf(...)` of the HMAC algorithms, now includes the ML-DSA algorithms. On a runtime without ML-DSA, building a validator from it throws `IllegalStateException`; on a runtime with it, ML-DSA tokens are accepted from `AKP` keys in the trusted key set. Name the algorithms your issuers use instead.
- ML-DSA credentials are larger. An ML-DSA-65 signature is 3,309 bytes (4,412 base64url characters), and an ML-DSA-87 signature is 4,627 bytes (6,170). Check:
  - proxy and servlet-container header limits for bearer tokens;
  - cookies, which browsers limit to about 4 KB;
  - any `maximumTokenLength` below its default;
  - the `StateSealer` budget for sealed logout hints (default 3,800 characters).
- An ML-DSA-87 public key adds about 3,500 characters to a key set. Raise `RemoteJwksSource.Builder.maximumResponseBytes` above its 256 KiB default if an issuer publishes many of them.
- Observers that alerted on `UNSUPPORTED_KEY_TYPE` for a provider's `AKP` key now receive a more specific reason, or none once the key is usable. Code that switches over `JwsAlgorithm` or `JwkSkipReason` needs a default branch, as COMPATIBILITY.md already states.

## 1.0.0 (2026-11-16)

First release.

### Added
- Foundations: `RevetsecException` with a fixed category, message and temporary-condition flag (neither flag value grants replay permission; see the [operation effect matrix](docs/failure-effects.md)); `StateSealer` for short values sealed with AES-256-GCM, bound to a context and a lifetime, with key IDs for rotation (see the [sealing-key lifecycle](docs/sealing-key-lifecycle.md)); an immutable JSON value model; and `OutboundUriPolicy`, which classifies outbound addresses without resolving hostnames.
- JWT and JWS verification: `JwtValidator` checks compact-serialization JWTs for one issuer against keys from `StaticJwksSource` or the lazily fetched, bounded-cache `RemoteJwksSource`. Algorithms come only from the validator's allowlist (RS256 by default); `none`, HMAC, header-supplied keys and key URLs, `crit`, `b64`, `zip`, and encrypted or JSON-serialized tokens are refused. A key set keeps only usable public keys and reports why each other key was skipped. See [supported algorithms](docs/supported-algorithms.md).
- Bounded signing through `JwsSigner`: PS256/PS384/PS512, RS256/RS384/RS512, ES256 on P-256, ES384 on P-384 and pure Ed25519, with checked public-key snapshots, exact bounded JSON claims and a key-pair check before any credential is produced. Application-owned private keys are never exported. Standalone public-key and JWKS publication uses `PublishedJwk` and `JwksPublisher`; see the [JWKS publication guide](docs/jwks-publication.md).
- Import-only `KeyImports` for certificates, SPKI, PKCS#8 and two-prime RSA PKCS#1 keys in the RSA, P-256, P-384 and Ed25519 profiles, with fixed input limits and a separately budgeted pair check. There is no key generation, private-key export or certificate trust engine. See [bounded key imports](docs/key-imports.md).
- OAuth and OpenID Connect client operations with browser-bound pending state, PKCE S256, raw callback parsing, checked identity results, refresh and UserInfo. Client authentication includes `private_key_jwt` assertions from rotating key snapshots, using the six RSA profiles, ES256/ES384 or Ed25519. OIDC separates ordered `acrPreferences` from the local `requiredAcrValues` acceptance set, and refresh keeps each login's acceptance set; see [flow assurance](docs/oidc-flow-assurance.md). The explicit Microsoft Entra common/organizations issuer policy uses signature-verified tenant decisions and tenant-bound UserInfo/refresh checks; hosted Entra acceptance remains unproven. See the [OAuth client guide](docs/oauth-client.md) and [issuer policy](docs/oidc-issuer-policy.md).
- Resource-server access-token validation: `JwtAccessTokenValidator` for RFC 9068 JWT access tokens and `TokenIntrospectionClient` for RFC 7662 introspection, both returning sealed `AccessTokenValidator` results. Introspection caches no credential result. Its endpoint backoff opens immediately on HTTP 401/429, and after three transport or 5xx failures in one cooldown window. See [resource-server validation](README.md#resource-server-validation).
- RP-Initiated OIDC Logout: trusted end-session metadata, an explicit ID-token-hint lifecycle bound to the original session reference, typed pending storage, GET/form POST preparation and correlation-only returns. Local POST/CSRF authorization and session termination remain application-owned and come first. See the [logout guide](docs/oidc-logout.md).
- Application-integrated OAuth authorization-server operations: browser authorization and consent, authorization-code exchange, refresh rotation, grant/token revocation, resource-only introspection, online access-token status, metadata and public JWKS responses. The issuer signs RS256 access tokens with a key from `OAuthIssuerSigningKey.fromRsaKeyPair`. Applications supply users, authentication, consent, grant policy, keys and authoritative atomic storage. See the [issuer application contracts](docs/oauth-server-application-contracts.md).
- Opt-in client-ID metadata documents (CIMD), integrated with registered-client selection and fresh code/refresh admission. Address selection and HTTP/TLS transport pin the numeric peer while preserving hostname verification, bounded chain construction and response parsing. Exact registrations are checked first, and source-separated security fingerprints bind consent and grants. Metadata scopes remain untrusted and require application approval. The application explicitly selects an `OAuthClientMetadataCache`, including the bounded `InMemoryOAuthClientMetadataCache`; the storage SPI does not qualify a shared cache deployment by itself.
- WebAuthn relying-party registration, discoverable sign-in, account-pinned reauthentication and credential management, with authoritative conditional credential transitions and explicit recovery admission. Reauthentication returns its own restricted `WebAuthnReauthenticationResult`; only success releases an account-, credential- and action-bound proof. Registration exposes and persists display-only AAGUID and backup flags, and successful sign-in and reauthentication expose the committed backup flags. Exact configured HTTPS origins may use the RP host or a dot-delimited child host; an eligible host is not wildcard trust. See the [browser/extension policy](docs/webauthn-browser-compatibility.md) and [passkey example](examples/passkeys-soklet/README.md).
- TOTP authenticator enrollment and confirmation, factor replacement and removal, replay-protected verification and one-use recovery-code batches, using epoch-fenced atomic state and application-owned recovery admission. Provisioning limits the final `otpauth` URI to 512 ASCII bytes and rejects unsafe display labels. See the [TOTP and recovery guide](docs/totp-recovery.md).
- Shared-clock stores for TOTP, WebAuthn and the OAuth issuer: stores return admitted-time observations and contextual commit receipts, and timed operations check immutable minima, authenticated entity floors and temporal predicates against fresh store time. Worker clocks are health inputs, not a time source. Results distinguish definitely unperformed work, uncertain mutation and known commitment that needs reconciliation. WebAuthn and TOTP operation timeouts are at least one second, and each commit's deadline reserves the store's declared UTC error. `WebAuthnStore` implementations must reclaim expired ceremonies, either within successful mutating commits as `InMemoryWebAuthnStore` does or through explicit admitted maintenance; the PostgreSQL example adds a bounded `reclaimExpiredCeremonies` call. The volatile in-memory stores detect host-clock discontinuities and start a new clock generation that fences in-flight work; they resume at once after a forward step and wait for the last published instant after a backward step, keeping stored credentials and factors. TOTP records use the TTR3 format and WebAuthn records the WAR2 format; any other format fails closed. See the [shared-clock store and consumer contract](docs/shared-clock-stores.md).
- A protocol-neutral `BrowserRequestOriginPolicy` with closed, redacted results combines raw `Sec-Fetch-Site` and `Origin` occurrences for browser request admission. The Soklet, Jakarta Servlet and javax Servlet adapters provide extraction helpers. Applications keep host, session, CSRF/action-token and route authorization responsibilities. See the [browser request-origin policy](docs/browser-request-origin-policy.md).
- Bounded Argon2id password hashing, native verifier checks, optional pepper policy and explicit bcrypt/PBKDF2 legacy verification. Applications select shared local work admission and keep account, password and session policy. See the [password hashing guide](docs/password-hashing.md).
- SAML service provider (SP) support, including HTTP-POST Single Logout in both directions with exact-root XML signatures, strict logout semantics and a shared atomic replay domain across POST and Redirect, explicit POST endpoints and metadata, logout form parsing, and Soklet and Servlet transport helpers. See the [SAML SP guide](docs/saml-sp.md).
- SCIM registered schemas and immutable resources, create/PUT validation, schema-bound filter policies, GET/SearchRequest queries, projection, index/cursor page framing, conditional headers, discovery and bounded response preparation. Ordered atomic PATCH and conservative membership reduction include explicit string matching, attempted/effective/supplied paths and PATCH response policy. `ScimResourceType.userInstance()` registers only the core User schema; register `ScimSchema.enterpriseUserInstance()` through `schemaExtensions(...)` to support Enterprise User attributes. The optional `ScimFilterEvaluator` evaluates a policy-approved filter against one resource; applications own collection retrieval, authorization and persistence. See [SCIM server primitives](docs/scim-server-primitives.md).
- Bounded SCIM filter and attribute-path syntax parsing with sealed results and fixed errors, an immutable six-kind AST, a Java 17 visitor, explicit serialization and default-deny policy configuration. Syntax success grants no query permission; the provider binds schemas and enforces complete policies. See [SCIM filter syntax](docs/scim-filters.md).
- Builder configuration diagnostics: `TotpAuthenticator.Builder`, `WebAuthnRelyingParty.Builder` and `OAuthAuthorizationServer.Builder` expose `configurationDiagnostics()`, an immutable list of fixed `ConfigurationDiagnostic` codes for the current configuration. Codes never include configured values, and inspection performs no I/O or collaborator calls. An empty list does not establish that storage, keys or recovery admission are ready. See [builder configuration diagnostics](docs/builder-diagnostics.md).
- Unpublished runnable examples: a self-issued Soklet MCP issuer with app-owned login and consent, a playground with OIDC, SAML and SCIM routes, and OIDC, logout, passkey, TOTP, password, key-import, provider-token and PostgreSQL store examples. They keep their documented state, session and recovery limitations; see [runnable examples](examples/README.md).

### Security
Pre-release hardening from the October and November 2026 security reviews:
- Shared caches isolate caller cancellation, introspection handles errors per token, injected HTTP authenticators and cookie handlers are rejected, and client-metadata admission, TLS chain construction, HTTP status classification and cache recovery are bounded.
- Refresh ID tokens must satisfy the original flow's ACR acceptance policy, not a different client default (review `3.jose-oauth-and-oidc.6`).
- WebAuthn ceremony expiry, atomic consumption and proof release use admitted store time and final recovery/time admission. Ordinary reads, barriers and no-effect refusals do not reclaim ceremonies or advance floors. Late known ceremony commits require reconciliation, and unknown writes release no proof. Checked reauthentication snapshots the caller's expected account handle before calling the store, so a store callback cannot change the post-commit account comparison.
- SAML text attributes remain visible under mutable unsigned namespace declarations, and any `xsi:type` on XSD-typed text elements is rejected. Replay admission is partitioned by connection. Logout consumes pending state only through conditional atomic `consumeIfMatches` after document validation and authenticated binding/correlation checks, so a signed but semantically invalid logout response consumes nothing; custom pending stores without it fail closed. Logout replay retention covers every supported age/skew policy for POST and Redirect, so a policy change cannot re-admit an accepted message.
- SCIM trusted resource construction and delegated string matching obey configured work limits, and SCIM refuses any submitted value for an assigned immutable attribute that is never returned instead of comparing it with the stored value.
- The Servlet and Soklet adapters validate credential-bearing redirects before writing responses.
- `OutboundUriPolicy.defaultInstance()` rejects the cloud metadata endpoints known as of 2026-09-27 (100.100.100.200, 168.63.129.16, fd00:ec2::23 and fd20:ce::254, and the names `metadata.google.internal` and `metadata.goog` and every name under them), the RFC 8215 local-use NAT64 prefix 64:ff9b:1::/48, and IPv4-translated literals around a rejected IPv4 address.
