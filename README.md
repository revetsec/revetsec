# Revetsec

### What Is It?

A zero-dependency Java library for OAuth 2.0 clients, resource servers and app-integrated token issuance, OpenID Connect relying parties, JOSE, SAML 2.0 service providers (SPs), SCIM 2.0 server primitives, WebAuthn passkeys, TOTP/recovery codes and password hashing.

Revetsec handles the application side of these protocols. It builds outbound requests, parses and validates what comes back, and returns an explicit outcome for expected success or rejection. TOTP storage and recovery-admission failures also have explicit outcomes; other infrastructure and configuration failures retain their documented exception boundaries. Your application keeps its own users, sessions, routes and storage.

Framework adapters for [Soklet](https://www.soklet.com) and the Servlet API are separate artifacts in their own repositories (see [Installation](#installation)).

The [runnable examples](examples/README.md) demonstrate OIDC sessions, protected
MCP resources, OAuth issuance, passkeys, TOTP and durable storage. Each project
documents its configuration and local HTTPS setup.
To run the example projects from source, install core and both test kits, build the examples with `mvn -f examples/pom.xml verify`, and launch
the applications with `java -jar`; see the
[setup instructions](examples/README.md#build-with-maven). Python is only needed
for optional verification fixtures.

### What's new in 1.3

Use one OAuth resource for users and services, [discover protected APIs](docs/oauth-client.md#protected-resource-discovery), and send proof-bound requests from a Java client to [your own issuer](docs/oauth-server-application-contracts.md#require-client-proofs) or an external provider. Coordinate [rotating credentials across workers](examples/delegated-refresh/README.md) and verify [Google and Apple backend tokens](examples/provider-backend-tokens/README.md).

The [examples](examples/README.md) show suspension across tenants, passkey signals and stronger authentication for one action. The [test kit](testkit/README.md) adds SCIM and SAML workflows. Read the [upgrade guide](docs/migration-1.3.0.md) before deploying, including the changed response to proof signals on a disabled issuer.

### What's new in 1.2

**Upgrading from 1.1.0?** Read the [migration notes](CHANGELOG.md#migration-notes) before deploying. Some public APIs changed. Applications that issue OAuth tokens need a new issuer namespace and users must authorize again. Applications that store passkeys with Revetsec need a storage reset and users must register their passkeys again.

Version 1.2.0 fixes passkey registration in Safari and on iPhone and iPad, disabling users from Microsoft Entra ID over SCIM, and sign-in with several providers, including GitHub Apps. It is recommended for everyone on 1.0 or 1.1. It also adds:

- Sign-in and token validation [keep working](docs/oauth-client.md) while a provider's discovery address is briefly unavailable.
- Applications can test sign-in, API authorization and passkeys without an identity provider or a browser, with the [test kit](testkit/README.md).
- The OAuth issuer can give [access tokens to machine clients](docs/scim-client-credentials.md), such as a provisioning service that calls your SCIM API.
- The OAuth issuer can accept [a company's own identity provider](docs/enterprise-managed-authorization.md) in place of a login and consent page (ID-JAG, an IETF draft), and clients can [authenticate with a key](docs/oauth-server-application-contracts.md#authenticate-clients-with-their-own-key) instead of a secret.
- Passkeys run at [`http://localhost`](examples/passkeys-soklet/README.md) during development, can be [added after a password sign-in](https://www.revetsec.com/docs/webauthn-passkeys) without a prompt, and a security key can be a second factor.
- A client can authenticate with [its platform's own identity token](docs/oauth-client.md#use-a-platform-issued-identity), such as a Kubernetes or GitHub Actions token, and can [call another API for the user](docs/oauth-client.md#call-another-api-for-the-user).
- APIs can accept [DPoP-bound access tokens](https://www.revetsec.com/docs/protect-an-api#accept-dpop-bound-tokens), which are useless to a thief without the client's private key.
- You can [move existing passkeys and authenticator apps](https://www.revetsec.com/docs/move-passkeys-and-authenticators) from another library.
- Refused passkey operations and refused SAML metadata now say why.
- The OAuth issuer can [withdraw a compromised signing key](docs/oauth-server-key-lifecycle.md#replace-a-compromised-signing-key) at once, and you can edit a client without its users having to authorize again.

### What's new in 1.1

Version 1.1.0 added:

- OAuth and OIDC browser flows can use [pushed authorization requests](docs/oauth-client.md#pushed-authorization-requests). OIDC also supports [provider-hosted signup](docs/oidc-flow-assurance.md#provider-hosted-signup) when the provider advertises it.
- Backends can [verify a Google web or Apple native ID token](examples/provider-backend-tokens/README.md) for a one-use login attempt through `BackendIdTokenValidator`.
- Terminals and limited-input devices can use [OAuth device authorization](docs/oauth-client.md#device-authorization-for-terminal-applications), with an opt-in profile for Google. Providers that issue device-grant ID tokens can also support [verified OIDC device sign-in](docs/oauth-client.md#sign-in-with-a-verified-openid-connect-identity).
- OIDC applications can receive [Back-Channel Logout](docs/oidc-logout.md#receive-a-provider-initiated-logout). The [PostgreSQL session example](examples/postgresql-backchannel-logout/README.md) shows how to handle retries and overlapping sign-ins.
- SAML service providers can [rotate approved IdP metadata](examples/saml-metadata-rollover/README.md) in a running process.
- Application store implementations can run the [JUnit conformance kit](store-conformance/README.md) on the classpath or module path.
- A [post-quantum guide](docs/post-quantum.md) explains which features rely on public-key algorithms that a future quantum computer could break, and what applications can do now.
- JWT validation, signing and JWKS publication support [ML-DSA](docs/post-quantum.md#sign-and-verify-jwts-with-ml-dsa) as an opt-in. Validation and signing need a Java runtime that provides it.

See the [changelog](CHANGELOG.md) for fixes and migration notes.

### Why?

Adding single sign-on, API protection or user provisioning to a Java application usually means assembling several libraries, one per protocol, each with its own dependency tree, release cadence and advisory stream.

Revetsec aims to cover the common application-side needs of these protocols with one artifact and the JDK: one dependency, one version, and one place to report and track security issues.

It provides protocol-specific library APIs rather than one abstraction over every protocol, and it does not treat an OAuth token response as an authenticated identity.

### Design Goals

- Application-side OAuth 2.0, OpenID Connect, SAML 2.0 and SCIM 2.0, plus WebAuthn, TOTP/recovery codes and password hashing
- Zero compile or runtime dependencies: the JAR plus the JDK is enough, enforced by the build and visible in the published POM
- Secure defaults: every relaxation is a named compatibility mode that is off by default and observable
- Validated identities are produced only by validators, with no public constructors, builders or factories for them
- Framework-neutral and raw-input-first: the core parses raw query strings, form bodies and header values, and adapters only translate
- Immutability and thread safety, with injectable [`Clock`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/time/Clock.html), [`HttpClient`](https://docs.oracle.com/en/java/javase/27/docs/api/java.net.http/java/net/http/HttpClient.html) and observers
- The common path for each protocol fits on one page of application code

### Validation outcomes

Operations with several expected outcomes expose one immutable sealed result API. Success, absence, malformed input, checked provider denial and local validation rejection remain explicit where applicable. Optional return values mean only a value is present or absent; they never hide a parsing or validation outcome.

| Operation | Result entry point | Outcomes |
| --- | --- | --- |
| Access-token validation | [`AccessTokenValidator`](https://javadoc.revetsec.com/com/revetsec/oauth/AccessTokenValidator.html)`.validateResult` | `Succeeded` with [`VerifiedAccessToken`](https://javadoc.revetsec.com/com/revetsec/oauth/VerifiedAccessToken.html), credential `Rejected` with fixed reasons, or introspection `RejectedEndpoint` |
| JWT validation | [`JwtValidator`](https://javadoc.revetsec.com/com/revetsec/jose/JwtValidator.html)`.validateResult` | `Succeeded` with a checked [`Jwt`](https://javadoc.revetsec.com/com/revetsec/jose/Jwt.html), or `Rejected` with a fixed JOSE reason |
| Bearer header parsing | [`BearerToken`](https://javadoc.revetsec.com/com/revetsec/oauth/BearerToken.html)`.fromAuthorizationHeaderValuesResult` | `Absent`, `Present` with an unverified credential, or `Malformed` |
| DPoP-bound access token | [`DpopAccessTokenValidator`](https://javadoc.revetsec.com/com/revetsec/oauth/DpopAccessTokenValidator.html)`.validateResult` | `Succeeded` with [`VerifiedAccessToken`](https://javadoc.revetsec.com/com/revetsec/oauth/VerifiedAccessToken.html), `NotPresented`, `Rejected` with a fixed reason and [`DpopError`](https://javadoc.revetsec.com/com/revetsec/oauth/DpopError.html), or introspection `RejectedEndpoint` |
| Sealed application state | [`StateSealer`](https://javadoc.revetsec.com/com/revetsec/StateSealer.html)`.unsealResult` | `Succeeded` with authenticated plaintext, or an opaque `Rejected` |
| New password hash | [`PasswordHasher`](https://javadoc.revetsec.com/com/revetsec/password/PasswordHasher.html)`.hashResult` | `Succeeded` with a stored verifier, `Rejected`, or `Unavailable` |
| Password verification | [`PasswordHasher`](https://javadoc.revetsec.com/com/revetsec/password/PasswordHasher.html)`.verifyResult` | `Matched` with rehash advice, `NotMatched`, `Rejected`, or `Unavailable` |
| OAuth callback | [`OAuthClient`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthClient.html)`.completeAuthorizationResult` | `Succeeded`, `Denied`, `RejectedAuthorizationError`, `RejectedEndpoint`, local `Rejected`, or pending-store `Failed` |
| OIDC callback | [`OidcClient`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcClient.html)`.completeAuthenticationResult` | `Succeeded`, `Denied`, checked authorization/endpoint rejection, local callback or ID-token rejection, or pending-store `Failed` |
| Pending transaction persistence | [`PendingAuthorization`](https://javadoc.revetsec.com/com/revetsec/oauth/PendingAuthorization.html)`.saveToResult` | `SAVED`, `ALREADY_PRESENT`, `CAPACITY_REFUSED`, `UNAVAILABLE`, or `INDETERMINATE`; redirect only after confirmed save |
| Callback parsing | [`AuthorizationResponse`](https://javadoc.revetsec.com/com/revetsec/oauth/AuthorizationResponse.html)`.fromQueryStringResult` / `fromFormBodyResult` | `Succeeded` with an untrusted callback, or fixed `Rejected` |
| Public-key document parsing | [`Jwks`](https://javadoc.revetsec.com/com/revetsec/jose/Jwks.html)`.fromJsonResult` | `Succeeded` with usable keys, or fixed structural `Rejected` |
| Metadata parsing | [`AuthorizationServerMetadata`](https://javadoc.revetsec.com/com/revetsec/oauth/AuthorizationServerMetadata.html)`.fromJsonResult` / [`OidcProviderMetadata`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcProviderMetadata.html)`.fromJsonResult` | `Succeeded` with checked metadata, or fixed `Rejected` |
| Call for a user or token exchange | [`OAuthClient`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthClient.html)`.requestJwtBearerResult` / `requestTokenExchangeResult` | `Succeeded` or `AccessTokenIssued` with tokens, `SecurityTokenIssued` with a token of another type, or fixed endpoint `Rejected` |
| Direct service token or OAuth refresh | [`OAuthClient`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthClient.html)`.requestClientCredentialsResult` / `refreshResult` | [`OAuthTokenRequestResult.Succeeded`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthTokenRequestResult.Succeeded.html) or fixed endpoint `Rejected` |
| Cached service token | [`ClientCredentialsTokenSource`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientCredentialsTokenSource.html)`.getAccessTokenResult` | [`AccessTokenAcquisitionResult.Succeeded`](https://javadoc.revetsec.com/com/revetsec/oauth/AccessTokenAcquisitionResult.Succeeded.html) or fixed endpoint `Rejected` |
| Revocation | [`OAuthClient`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthClient.html)`.revokeResult` | [`OAuthRevocationResult.Succeeded`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthRevocationResult.Succeeded.html) or fixed endpoint `Rejected` |
| OIDC refresh | [`OidcClient`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcClient.html)`.refreshResult` | [`OidcRefreshResult.Succeeded`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcRefreshResult.Succeeded.html), `Unverified` with the refresh token to keep, local `Rejected`, or `RejectedEndpoint` |
| UserInfo | [`OidcClient`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcClient.html)`.fetchUserInfoResult` | [`OidcUserInfoResult.Succeeded`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcUserInfoResult.Succeeded.html), local `Rejected`, or `RejectedEndpoint` |
| Restored session reference | [`OidcSessionReference`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcSessionReference.html)`.fromSerializedFormResult` / [`SamlSessionReference`](https://javadoc.revetsec.com/com/revetsec/saml/SamlSessionReference.html)`.fromSerializedFormResult`, or their sealed-form counterparts | A structural/session reference or a fixed rejection; no authenticated identity |

For example, an application can switch over JWT validation results:

```java
switch (validator.validateResult(compactJwt)) {
  case JwtValidationResult.Succeeded success ->
    useValidatedJwt(success.getJwt());
  case JwtValidationResult.Rejected rejection ->
    rejectRequest(rejection.getReason());
  default -> rejectRequest();
}
```

The application supplies the handling functions.
These hierarchies may gain variants, so keep a rejecting default in switches. Only successful validation releases a checked value;
expired or rejected tokens expose no identity or claims. Parsing a bearer header grants no permission. Sealed-state rejection exposes
no distinction between expiry, wrong context, unknown key or authentication failure. Result diagnostics redact their data.

Actual endpoint unavailability, malformed provider responses, transport, metadata and configuration failures retain their documented exception boundaries. Pending-store completion failures have fixed result variants. A checked callback `access_denied` yields `Denied`; other checked callback errors, including reported `server_error` and `temporarily_unavailable`, yield `RejectedAuthorizationError` with a fixed [`OAuthEndpointError`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthEndpointError.html). Endpoint client rejections carry only that fixed error and HTTP status. Completion result methods execute once and preserve atomic-store consumption,
the sealed-cookie replay boundary and observer behavior. The application clears pending cookies on every outcome and chooses generic
HTTP errors rather than reflecting detailed validation reasons to a remote caller.

### Design Non-Goals

- Operating a hosted identity service, OpenID Provider or SAML identity provider (IdP)
- Implicit, hybrid and resource-owner-password flows, PKCE `plain`, and bearer tokens in query strings
- SAML Artifact binding, SOAP back-channel, ECP/PAOS, SAML 1.1 and WS-Federation
- RSA 1.5 and 3DES in XML Encryption, and unauthenticated AES-CBC decryption
- Sessions, user storage, routing, tenancy and persistence, which stay in your application
- Logging-framework integration, dependency injection, `ServiceLoader` discovery, Java serialization and reflection-based data binding

### Do Zero-Dependency Libraries Interest You?

Similarly-flavored commercially-friendly OSS libraries are available.

- [Soklet](https://www.soklet.com) - DI-friendly HTTP/1.1 server with support for virtual threads, Server-Sent Events, and Model Context Protocol
- [Pyranid](https://www.pyranid.com) - makes working with JDBC pleasant
- [Lokalized](https://www.lokalized.com) - natural-sounding translations (i18n) via expression language

### License

[Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0)

Attributions are kept in [`NOTICE`](NOTICE).

### Installation

Revetsec is a single JAR. JDK 17 or newer is required, with a minimum runtime of Java 17.0.3. ML-DSA signing and verification need a Java runtime that provides it; everything else, including publishing ML-DSA public keys, keeps the Java 17.0.3 floor. See the [post-quantum guide](docs/post-quantum.md#sign-and-verify-jwts-with-ml-dsa).

The examples below use `com.revetsec:revetsec:1.3.0`. See the [available versions on Maven Central](https://central.sonatype.com/artifact/com.revetsec/revetsec/versions).

#### Maven

```xml
<dependency>
  <groupId>com.revetsec</groupId>
  <artifactId>revetsec</artifactId>
  <version>1.3.0</version>
</dependency>
```

#### Gradle

```groovy
repositories {
  mavenCentral()
}

dependencies {
  implementation 'com.revetsec:revetsec:1.3.0'
}
```

#### Framework adapters

Each adapter lives in its own repository, and its README lists its coordinates. An adapter declares Revetsec core and its framework API as `provided` dependencies, so your application declares both.

- [revetsec-soklet](https://github.com/revetsec/revetsec-soklet) for [Soklet](https://www.soklet.com) 4, requiring Java 21 or newer ([Javadoc](https://soklet.javadoc.revetsec.com))
- [revetsec-servlet-jakarta](https://github.com/revetsec/revetsec-servlet-jakarta) for the `jakarta.servlet` API ([Javadoc](https://jakarta.javadoc.revetsec.com))
- [revetsec-servlet-javax](https://github.com/revetsec/revetsec-servlet-javax) for the legacy `javax.servlet` API ([Javadoc](https://javax.javadoc.revetsec.com))

### Scope

Revetsec includes:

- OAuth 2.0 client
- App-integrated OAuth token issuance, with application-owned users, auth decisions and durable storage
- OAuth 2.0 resource server
- OpenID Connect relying party, including explicit [RP-Initiated Logout](docs/oidc-logout.md)
- JOSE: JWS verification, bounded RSA/EC/Ed25519/ML-DSA signing, JWK and JWK Sets, and JWT validation
- SAML 2.0 SP for Web Browser SSO, including encrypted assertions and front-channel Single Logout
- SCIM 2.0 server primitives
- WebAuthn relying-party registration, sign-in and account management
- TOTP authenticator enrollment, replay-protected verification and one-use recovery codes
- Argon2id password hashing with bounded work and explicit legacy verification

The sections below link API usage to runnable application source and detailed configuration guides.

### TOTP and recovery codes

`TotpAuthenticator` provides confirmed enrollment, factor replacement/removal, replay-protected TOTP verification and one-use recovery-code batches. `importFactorResult` takes over the TOTP secrets of another system, so users keep their authenticator app; see [Move existing passkeys and authenticator apps](https://www.revetsec.com/docs/move-passkeys-and-authenticators). The application supplies durable opaque-record storage and an independent deployment recovery gate; accounts, authorization, primary authentication and sessions remain application-owned. Core stays at Java 17. See the [TOTP and recovery guide](docs/totp-recovery.md), [complete Soklet 4 integration](examples/totp-soklet/README.md), and [PostgreSQL storage recipe](examples/postgresql-pending-store/README.md#durable-totp-fixture).

### Password hashing

`PasswordHasher` creates Argon2id password verifiers, checks native stored forms, and optionally verifies selected bcrypt or PBKDF2 legacy records for migration. The application supplies a shared process-local work gate and owns account admission, password policy, credential-version compare-and-set, MFA and sessions. Optional pepper keys are separate from the credential database. See the [password hashing guide](docs/password-hashing.md).

### JOSE

`PublishedJwk` and `JwksPublisher` publish application-owned public verification keys without an OAuth authorization server. RSA (RS*/PS*), EC and Ed25519 keys, ML-DSA (`AKP`, algorithm required), certificate chains, HTTP caching and Soklet/Servlet adapters are covered in the [standalone JWKS publication guide](docs/jwks-publication.md).

The [`JwtValidator`](https://javadoc.revetsec.com/com/revetsec/jose/JwtValidator.html) API validates a JWT signed with a public key, for one issuer, against a JSON Web Key Set. A [`RemoteJwksSource`](https://javadoc.revetsec.com/com/revetsec/jose/RemoteJwksSource.html) fetches your IdP's key set on the first validation that needs it, on the calling thread, and caches it. Building either does no I/O.

```java
// Share this thread-safe key source for this issuer.
var keySource = RemoteJwksSource
  .withUri(URI.create("https://login.example.com/.well-known/jwks.json"))
  .build();

// Share this thread-safe validator across requests.
var validator = JwtValidator.withIssuer("https://login.example.com")
  .jwksSource(keySource)
  .expectedAudiences(Set.of("https://api.example.com"))
  .requiredClaims(Set.of("sub"))
  .build();

var result = validator.validateResult(token);
if (result instanceof JwtValidationResult.Succeeded success) {
  var jwt = success.getJwt();
  var subject = jwt.getClaims().getSubject().orElseThrow();
  // Apply application claim and permission checks to this validated JWT.
} else {
  // Reject the token; this outcome releases no checked claims.
}
```

Only the success variant releases the checked JWT. A rejection carries a fixed reason; remote key-source unavailability remains a [`JwksUnavailableException`](https://javadoc.revetsec.com/com/revetsec/jose/JwksUnavailableException.html) for the application error handler, and its `getReason()` says what went wrong. Share one validator, and one key source, across threads. By default a token must be signed with RS256 and carry `iss`, `exp` and an expected audience, and its times are checked with 60 seconds of clock skew. `allowedAlgorithms` widens the algorithms (see [supported algorithms](docs/supported-algorithms.md)). ML-DSA is never a default, and `build()` throws `IllegalStateException` on a runtime that does not provide an allowed ML-DSA algorithm. A [`JoseObserver`](https://javadoc.revetsec.com/com/revetsec/jose/JoseObserver.html) receives each validation, key-set fetch and skipped key. When key-set URLs come from your tenants, see "JSON Web Key Sets" in [SECURITY.md](SECURITY.md).

### OAuth client

The [`OAuthClient`](https://javadoc.revetsec.com/com/revetsec/oauth/OAuthClient.html) API supports authorization code with PKCE S256, client credentials, refresh, revocation, the JWT bearer grant, token exchange, and client authentication with a generated private-key assertion or a platform-issued token. It accepts static metadata or discovers an authorization server lazily. Browser completion checks the pending browser binding, state, callback route and issuer before token exchange. The [OAuth client guide](docs/oauth-client.md) covers cookie and store setup, concurrent replay, return destinations and the raw-token boundary.

Application-owned key files can use the [bounded import guide](docs/key-imports.md) and [Java 17 key-import example](examples/key-import/README.md). Imports and pair checks do not establish certificate trust or authorize key use.

### OpenID Connect sign-in

Use `OidcClient` when a browser login must produce a validated identity. Configure the issuer, registered client credentials and exact callback URI from trusted startup configuration:

```java
// Share this thread-safe client across requests for this issuer and registration.
var oidc = OidcClient.withIssuer("https://login.example.com")
  .clientId(clientId)
  .clientAuthentication(ClientAuthentication.fromClientSecretBasic(clientSecret))
  .redirectUri(URI.create("https://app.example.com/callback"))
  .build();
```

`beginAuthentication()` creates the browser redirect and pending transaction. Bind that transaction to the initiating browser; with an atomic pending store, redirect only after `saveToResult` returns `SAVED`. Parse the raw query/form callback and pass the browser-bound pending source and trusted receiving URI to `completeAuthenticationResult`. Only `OidcAuthenticationResult.Succeeded` releases an identity. Key accounts by the exact issuer and subject, then apply application authorization and rotate the session/CSRF token. Clear pending cookies on every outcome; an OAuth token response or restored session reference is not an identity.

Start with the [barebones OIDC application](examples/barebones-oidc/README.md), its [client construction](examples/barebones-oidc/src/main/java/com/revetsec/examples/barebones/BarebonesOidc.java) and [begin/callback/session handlers](examples/barebones-oidc/src/main/java/com/revetsec/examples/barebones/OidcApplication.java). It supports query and form-post callbacks with bounded local stores. The [browser authorization guide](docs/oauth-client.md#browser-authorization) covers pending cookies, raw callbacks and the shared-store replay boundary; the [Entra issuer policy guide](docs/oidc-issuer-policy.md) covers explicit tenant policy.

### OAuth authorization server

The `com.revetsec.oauth.server` package implements authorization, token issuance, refresh, revocation, introspection, metadata and JWKS operations. The application supplies registered clients, subject authentication, consent, grant policy, a durable atomic store, signing keys and the browser session. An issuer can also give [tokens to machine clients](docs/scim-client-credentials.md), such as a provisioning service that calls your SCIM API; one that serves only machine clients needs no browser sign-in. With [enterprise-managed authorization](docs/enterprise-managed-authorization.md), a customer's identity provider can vouch for a user, and the client gets a token without a browser. See the [application-contract guide](docs/oauth-server-application-contracts.md) and the [self-issued runnable example](examples/self-issued/README.md).

### WebAuthn passkeys

`WebAuthnRelyingParty` provides registration, discoverable sign-in, account-pinned reauthentication and credential management. Supply an authoritative `WebAuthnStore`, managed record-sealing keys and an application-owned recovery admission gate:

```java
// Share this thread-safe relying party for this RP, namespace and storage/key policy.
var passkeys = WebAuthnRelyingParty.withRelyingPartyId("app.example.com")
  .relyingPartyName("Example application")
  .allowedOrigins(Set.of("https://app.example.com"))
  .credentialNamespace("accounts")
  .store(passkeyStore)
  .stateSealer(passkeyRecordSealer)
  .recoveryGate(recoveryGate)
  .build();
```

Begin account-approved enrollment with `beginRegistrationResult`, or discoverable sign-in with `beginAuthenticationResult`. Bind each ceremony to the browser session and return options only from `Prepared`. Complete using the saved ceremony ID, raw browser credential JSON and the same binding. Only successful completion releases proof; uncertain or reconciliation outcomes require deliberate recovery handling. For a sensitive action, call `completeReauthenticationResult` with the application-approved account handle and exact action purpose. Only its `Succeeded` leaf carries the restricted `WebAuthnReauthentication` proof; match its ceremony ID to the original one-use pending action, recheck the current session/account/scope, and atomically consume that action before applying it. `completeAuthenticationResult` accepts only sign-in ceremonies. Keep recovery admission through the application's session/action transition. The application owns enrollment approval, credential-management authorization, CSRF and sessions.

Three registration modes cover common rollouts:

- `PASSKEY`, the default, creates a passkey that signs in alone and approves sensitive actions.
- `PASSKEY_UPGRADE` lets a supporting browser save a passkey after a password sign-in without a prompt. Until `isUserVerificationEstablished()` is `true`, ask for another factor after a sign-in with it. Keep the sign-in until then with `toSealedSignIn`, and finish it with `establishUserVerificationResult`. The same passkey is not another factor: for a security key, pass the sealed sign-in to `beginSecondFactorResult`.
- `SECURITY_KEY` registers a key that works only as a second factor after a password, through `beginSecondFactorResult` and `completeSecondFactorResult`.

For local development, `WebAuthnRelyingParty.withLocalhostForDevelopment()` accepts `http://localhost` without a certificate. To keep the passkeys that users registered with another library, call `importCredentialResult`; the [migration guide](https://www.revetsec.com/docs/move-passkeys-and-authenticators) describes the whole change.

Registration also releases display-only AAGUID and backup metadata; successful sign-in and reauthentication release
the committed backup flags. Keep these in the application's credential-management rows. Under none attestation the
AAGUID is self-reported and must never drive authorization or authenticator policy. See the
[browser/extension profile](docs/webauthn-browser-compatibility.md#credential-display-metadata).

For browser state-changing routes, the protocol-neutral [`BrowserRequestOriginPolicy`](docs/browser-request-origin-policy.md)
combines raw `Sec-Fetch-Site` and `Origin` occurrences into a fixed, redacted result. It complements rather than
replaces application session, action-token and CSRF controls.

The [runnable passkey example](examples/passkeys-soklet/README.md) and its [application handlers](examples/passkeys-soklet/src/main/java/example/passkeys/PasskeyApp.java) show the complete browser flow, reauthentication and removal. Its default store and keys are disposable and vanish at restart. For an established service, follow the [store/time/recovery contract](docs/shared-clock-stores.md) and [durable storage recipe](examples/postgresql-pending-store/README.md). Check the [browser/extension policy](docs/webauthn-browser-compatibility.md) for accepted JSON shapes and compatibility limits; a local or virtual-authenticator example does not establish physical-key or synced-credential compatibility.

### JWS signing

The [`JwsSigner`](https://javadoc.revetsec.com/com/revetsec/jose/JwsSigner.html)`.fromRsaKeyPair(privateKey, publicKey, `[`JwsAlgorithm`](https://javadoc.revetsec.com/com/revetsec/jose/JwsAlgorithm.html)`.PS256)` creates a reusable signer with a checked public-key snapshot. It retains an application-owned private key without exporting it. Call `warmUp(remainingBudget)` for an explicit noncredential pair probe. Supply a typed [`JwtSigningHeader`](https://javadoc.revetsec.com/com/revetsec/jose/JwtSigningHeader.html) and [`JwtClaimsSet`](https://javadoc.revetsec.com/com/revetsec/jose/JwtClaimsSet.html) to sign a compact JWT without manual JSON serialization:

```java
// Share this thread-safe signer across requests.
var signer = JwsSigner.fromRsaKeyPair(
  privateKey, publicKey, JwsAlgorithm.PS256);
var now = Instant.now();
var claims = JwtClaimsSet.builder()
  .issuer("https://issuer.example.com")
  .subject("user-123")
  .audiences(List.of("https://api.example.com"))
  .issuedAt(now)
  .expiresAt(now.plusSeconds(300))
  .claim("role", "reader")
  .build();
var header = JwtSigningHeader.withType(JwtType.JWT)
  .keyId("key-1")
  .build();

var jwt = signer.fromHeaderAndClaims(header, claims);
```

The [`JwtType`](https://javadoc.revetsec.com/com/revetsec/jose/JwtType.html) enum supplies the protected header's `typ`; `alg` comes from the signer. The convenience method signs immediately with a two-second operation budget. Use `signer.withHeaderAndClaims(header, claims).remainingBudget(budget).build()` to override that budget; constructing the builder does not sign. The terminal `build()` signs and verifies the output before releasing the compact credential. The existing `toCompactSerialization(type, keyId, certificateSha256Thumbprint, claimsUtf8, remainingBudget)` remains available to sign an exact, bounded JSON object supplied as bytes.

PS256, PS384, PS512, RS256, RS384 and RS512 are supported through `fromRsaKeyPair`; the EC, Ed25519 and ML-DSA factories add ES256, ES384, Ed25519, ML-DSA-44, ML-DSA-65 and ML-DSA-87. The optional 32-byte thumbprint is the SHA-256 digest of a DER certificate. The application supplies claims and remains responsible for their meaning. A checked JCA exception or provider [`RuntimeException`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/lang/RuntimeException.html), mismatched pair or exhausted budget produces a fixed [`JwsSigningException`](https://javadoc.revetsec.com/com/revetsec/jose/JwsSigningException.html); it emits no partial credential. Provider [`Error`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/lang/Error.html) values propagate after buffer cleanup, following the library’s unexpected-error boundary. JCA providers must cooperate with synchronous time budgets. See [algorithms and bounds](docs/supported-algorithms.md#bounded-signing-jwssigner). OAuth clients support private_key_jwt, and the issuer implements token issuance.

### Status

Version 1.0.0 establishes Revetsec's first public compatibility baseline; see [COMPATIBILITY.md](COMPATIBILITY.md).

The application supplies users, permissions, sessions, routes and durable storage. The Soklet, Jakarta Servlet and javax Servlet adapters provide transport helpers across OAuth, bearer admission, issuer endpoints, SAML, SCIM and WebAuthn as documented in each adapter. Applications choose validators and make permission decisions.

Revetsec has not been independently audited. The [threat model](docs/threat-model.md) describes protocol and storage trust boundaries. For post-quantum planning, see the [post-quantum guide](docs/post-quantum.md).

To report a vulnerability, see [SECURITY.md](SECURITY.md).

### Development Verification

With `JAVA_HOME` pointing at JDK 17 or newer:

```shell
$ mvn -B -ntp -Dmaven.javadoc.skip=true verify
```

[CONTRIBUTING.md](CONTRIBUTING.md) gives the local commands for each check in `ci.yml` that gates a pull request, and names the other workflows. The workflows in [`.github/workflows/`](.github/workflows/) remain the source of truth.

### Resource-server protocol helpers

The [`BearerToken`](https://javadoc.revetsec.com/com/revetsec/oauth/BearerToken.html)`.fromAuthorizationHeaderValuesResult(values)` operation parses raw Authorization fields into an **unverified** credential. Preserve duplicates: an empty list returns `Absent`; malformed or multiple values return `Malformed`, which the application can map to `invalid_request`. Only `Present` carries a credential. Other authentication schemes follow the same strict malformed-input policy. The credential has no public value getter. Parsing grants no identity or permission; pass the credential to a configured resource validator.

The [`BearerChallenge`](https://javadoc.revetsec.com/com/revetsec/oauth/BearerChallenge.html)`.builder().resourceMetadata(metadataUri).build().getHeaderValue()` supplies a bounded initial challenge with no error. Set a trusted realm, fixed error/description or required operation scopes as appropriate; the application chooses the HTTP status. At least one rendered parameter is required. [`ProtectedResourceMetadata`](https://javadoc.revetsec.com/com/revetsec/oauth/ProtectedResourceMetadata.html)`.withResource(resourceUri)` renders header-only bearer metadata and derives its well-known URI from raw path/query components, preserving the configured identifier. Both are pure helpers with HTTPS defaults and an explicit loopback HTTP option.

The [`AuthorizationResponse`](https://javadoc.revetsec.com/com/revetsec/oauth/AuthorizationResponse.html)`.fromFormBodyResult(body, contentTypeValues, rawQuery)` operation validates one bounded raw form Content-Type with absent/UTF-8 charset, then applies the existing duplicate and query/body channel checks. The result parser also accepts an explicit-charset overload. Transports that collapse identical physical header values need a trusted edge that rejects duplicate Authorization and Content-Type fields.

### Resource-server validation

The [`JwtAccessTokenValidator`](https://javadoc.revetsec.com/com/revetsec/oauth/JwtAccessTokenValidator.html)`.withIssuer(issuer).expectedAudiences(`[`Set`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/util/Set.html)`.of(resource)).build()` validates strict RFC 9068 JWT access tokens. It requires an access-token type, exact issuer, intended audience, valid signature, `exp`, `iat`, and nonempty `sub`, `client_id` and `jti`. Its public-key algorithm default is RS256. A supplied key source bypasses discovery; static keys perform no network I/O. For a provider that does not mark access tokens with that type, the explicit `UNTYPED_ACCESS_TOKENS` mode needs a required claim or claim value that the provider puts only in access tokens, such as `requiredClaimValues(Map.of("typ", "Bearer"))` for Keycloak; see [compatibility modes](docs/compatibility-modes.md). The mode does not grant permissions. [Provider samples](docs/provider-samples.md) lists the settings that the covered providers need.

The [`TokenIntrospectionClient`](https://javadoc.revetsec.com/com/revetsec/oauth/TokenIntrospectionClient.html)`.withOAuthClient(confidentialClient).expectedAudiences(`[`Set`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/util/Set.html)`.of(resource)).build()` inherits the OAuth client's authentication, issuer, HTTP policy, clock and deadlines. Each validation sends one authenticated JSON introspection request. Active and inactive results are uncached; the response must identify the intended audience. Non-transient endpoint client errors return [`AccessTokenValidationResult.RejectedEndpoint`](https://javadoc.revetsec.com/com/revetsec/oauth/AccessTokenValidationResult.RejectedEndpoint.html), which carries no Bearer invalid-token error. Outages and malformed provider responses remain exceptions. Endpoint-wide backoff opens immediately for 401/429 or after any three transport/5xx failures within one cooldown window, then admits one recovery probe.

Both implement [`AccessTokenValidator`](https://javadoc.revetsec.com/com/revetsec/oauth/AccessTokenValidator.html) with one `validateResult` operation for sealed outcomes. Only `Succeeded.getAccessToken()` releases checked proof. [`VerifiedAccessToken`](https://javadoc.revetsec.com/com/revetsec/oauth/VerifiedAccessToken.html) contains checked claims, optional subject/client ID/expiry, audiences and scopes; it has no incoming-credential getter. Claims are sensitive explicit access. Empty scopes grant no permission, and application code still decides operation, tenant and object authorization.

An API whose clients use DPoP wraps either validator in [`DpopAccessTokenValidator`](https://javadoc.revetsec.com/com/revetsec/oauth/DpopAccessTokenValidator.html), which checks the proof, the key that the token is bound to, and that each proof is used once. See [Accept DPoP-bound tokens](https://www.revetsec.com/docs/protect-an-api#accept-dpop-bound-tokens).

Role-specific discovery needs only issuer/JWKS for JWT or issuer/introspection endpoint for introspection. OAuth clients require a token endpoint. Each authorization flow also requires its own browser or device endpoint when started. `warmUp()` performs discovery/key loading without validating a credential, and fails when no loaded key fits an allowed algorithm. Builds perform no I/O and start no threads.

Generated OAuth `private_key_jwt` authentication uses [`ClientAssertionSigningKey`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientAssertionSigningKey.html) and a caller-thread [`ClientAssertionKeyProvider`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientAssertionKeyProvider.html). See [the OAuth client guide](docs/oauth-client.md#private-key-client-assertions) for role metadata, audience compatibility and deadline rules.

### Microsoft Entra issuer policy

OIDC clients can explicitly select the fixed public-cloud `common` or `organizations` v2.0 issuer policy with an application-owned allowed-tenant predicate. The engine verifies the token signature and the actual tenant/issuer/JWK binding before invoking that predicate. The authenticated account key remains the actual tenant issuer and subject. See [the issuer policy guide](docs/oidc-issuer-policy.md) for metadata, UserInfo and refresh behavior. Configure the allowed-tenant policy and provider registration for your application.
