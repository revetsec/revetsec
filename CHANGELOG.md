# Changelog

All notable changes to Revetsec are recorded in this file.

Each release gets a `## X.Y.Z (YYYY-MM-DD)` heading with Added, Changed, Fixed, Security and Migration Notes sections as needed. A released security fix names its GHSA or CVE ID when assigned; pre-release hardening without an advisory names its review. Changes that reject previously accepted insecure input, or that remove an algorithm from a default, are listed under Security (see the security-tightening policy in [COMPATIBILITY.md](COMPATIBILITY.md)).

## 1.1.1 (2026-12-16)

This release fixes cases where Revetsec refused valid responses from real browsers and providers. It adds no public API and changes no stored format.

### Fixed

- Passkeys:
  - Registration works in Safari, in browsers on iPhone and iPad, and in other browsers that do not report whether the new passkey is discoverable. Extension results that Revetsec did not request are ignored. A registration that the browser reports as not discoverable (`rk: false`) is still refused.
  - Sign-in and reauthentication accept Safari responses from a hardware security key (`appid: false`) and responses without `clientExtensionResults`. `appid: true` is still refused, and the signed RP ID hash must still match.
- SCIM, with the Microsoft Entra ID preset:
  - Entra's default request to disable a user, which sends `active` as the string `"False"`, is accepted. `BOOLEAN_STRINGS` now accepts `"true"` and `"false"` in any ASCII letter case wherever the schema type is Boolean.
  - A PATCH that sets a phone number or address field the user does not have yet creates it. Before, the whole request failed with `noTarget`. `PATCH_VALUE_PATH_UPSERT` covers `phoneNumbers[type eq "..."].value` and the text fields of `addresses[type eq "..."]` as well as emails, and never creates roles, entitlements or group members.
- OAuth and OIDC client:
  - A token response with an empty `scope`, which GitHub Apps send, is accepted. `getGrantedScopes()` returns an empty set for it and does not fall back to the requested scopes.
  - A token response whose `scope` is a JSON array, which Twitch sends, is accepted. `getScope()` returns the names joined with a space.
  - Device sign-in works with GitHub. Pending, slow-down, denied and expired answers are recognized on HTTP 200 and every 4xx status, for OAuth and OIDC device grants.
  - JSON responses and key sets labeled with a charset other than UTF-8 are accepted. The label is ignored, and the body must still be valid UTF-8.
- Key sets:
  - RSA keys whose modulus starts with one zero sign byte are usable, as CILogon, Zoho and some PayPal keys publish them. Their thumbprint is the same as for the minimal encoding.
  - Keys whose `x5c` certificate is wrapped into lines, as ID.me publishes them, are usable. The certificate must still hold the same key.
- The OAuth issuer accepts a confidential client that uses HTTP Basic and also sends its own `client_id` in the form body, as the official MCP Python SDK does. A different or empty body `client_id` now receives 400 `invalid_request`; before, it received 401 `invalid_client`.
- IdP-initiated SAML login accepts a response whose `RelayState` field is present but empty, which Okta sends. A nonempty `RelayState` is still refused there.
- Examples and Servlet recipes:
  - Cookies from other applications on the same host, such as Google's `g_state`, no longer make a request fail or sign the user out. The example HTTPS proxy configurations forward such cookies too, and the Caddyfile that the passkey example generates now loads.
  - The Microsoft Entra ID login example, the barebones example and the Servlet OIDC recipes no longer require the provider to advertise PKCE. They still send an S256 challenge on every login.
  - Sign-in with `response_mode=form_post` works when the provider's page sends `Origin: null`, as Keycloak does by default.
  - The self-issued MCP example accepts the loopback redirects of Claude Code, Codex, Cursor, Visual Studio Code and Zed, and starts with a client registered at `http://localhost`.

### Changed

- The password guide shows how to hide whether an account exists.
- The issuer guide warns that raising its timing settings normally revokes existing grants at their next refresh, and lists the redirect options that common MCP clients need.
- The SAML guide explains that logout requests with an encrypted NameID are refused, and which Shibboleth IdP setting to change.
- The compatibility policy lists the JDK modules that an application with its own `module-info.java` must require.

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
