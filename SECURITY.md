# Security Policy

This policy covers Revetsec core (`com.revetsec:revetsec`) and its adapters (`revetsec-soklet`, `revetsec-servlet-jakarta` and `revetsec-servlet-javax`). Each of those repositories carries an identical copy of this file.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately by emailing security@revetware.com.

Include the affected Revetsec artifact and version (or commit), a concise description of the issue, and any reproduction steps or proof-of-concept details that can be shared safely. Please do not open a public GitHub issue for suspected vulnerabilities until we have coordinated disclosure.

You should receive an acknowledgment within 3 business days. We will work with you on a coordinated disclosure timeline appropriate to the severity of the issue. Fixed vulnerabilities are published as GitHub Security Advisories, and the CHANGELOG entry for the fixing release names the GHSA or CVE ID.

GitHub private vulnerability reporting is planned for these repositories but is not enabled yet. Once it is, you can also report through a repository's **Security** tab. The website’s [security contact file](https://www.revetsec.com/.well-known/security.txt) lists the reporting address and disclosure policy.

## Supported Versions

Revetsec 1.2.x is the current supported release line. Security fixes are released on the newest 1.2.x version. If you use 1.0.x or 1.1.x, upgrade to the newest 1.2.x version to receive them; the [core changelog](https://github.com/revetsec/revetsec/blob/main/CHANGELOG.md) has migration notes. Development source between releases is not a supported build, although reports against it are welcome.

| Release line | Status |
| --- | --- |
| `1.2.x` | Supported |
| `1.1.x` | Not supported; upgrade to 1.2.x |
| `1.0.x` | Not supported; upgrade to 1.2.x |
| Development source between releases | Unsupported builds; reports welcome |

## Scope

Reports about Revetsec-authored behavior are in scope, for example: protocol message parsing and validation, signature and token verification, pending-state handling, outbound HTTP requests, resource limits, and the adapters' translation of framework requests and responses. Reports showing that a documented default, invariant or boundary does not hold are especially appreciated.

Revetsec core has no runtime dependencies, but it relies on the JDK's own cryptography, XML parsing and XML Signature implementation. The XML Signature implementation ships inside the JDK and is derived from Apache Santuario. Report vulnerabilities in the JDK itself to your JDK vendor, and keep your runtime current with the JDK's quarterly critical patch updates. Revetsec requires Java 17.0.3 or newer. TLS key exchange, including any hybrid post-quantum group, is configured by the Java runtime or the application's TLS edge and negotiated with the peer; Revetsec sets no TLS named groups.

The core repository also holds test tooling that is never published, such as fuzzing, interop and verification harnesses and a scripted SAML test identity provider. A flaw there is in scope when it could hide a defect in Revetsec, for example a test partner that accepts or produces a message it should not.

## Security Boundary and Non-Claims

Revetsec parses and validates protocol messages for the application side of OAuth 2.0, OpenID Connect, SAML 2.0 and SCIM 2.0. It does not claim to secure an application or deployment end to end. In particular:

- Revetsec's OAuth authorization-server engine issues credentials under application-supplied user, login, consent and storage decisions. Revetsec is not an OpenID Provider or SAML identity provider.
- The application owns sessions, cookies, user storage, account linking, and the tenant scoping of external identities. See the [identity mapping guide](https://github.com/revetsec/revetsec/blob/main/docs/identity-mapping.md).
- For SCIM, Revetsec enforces schema and mutability rules only. Which privilege-bearing attributes (roles, entitlements, administrator flags) a given SCIM client may write is the application's authorization policy.
- Fuzzing, conformance-suite runs, interop tests, differential testing and internal reviews are evidence for their stated cases. They are not a third-party penetration test, a certification, or proof that no vulnerabilities exist.
- ML-DSA covers JWS verification, `JwsSigner` signing and JWKS publication when an application selects it. TLS, SAML, WebAuthn, the OAuth issuer and client assertions keep their current algorithms and their exposure to a future quantum computer; see the [post-quantum guide](https://github.com/revetsec/revetsec/blob/main/docs/post-quantum.md).

Revetsec has not been independently audited. The [threat model](https://github.com/revetsec/revetsec/blob/main/docs/threat-model.md) maps implemented invariants to tests, and the interoperability, differential, fuzzing and conformance documentation in the core repository describes what each check covers and its limits. The SAML review was internal and AI-assisted; bounded local Burp/SAML Raider and ZAP passes supplemented it. None of this is a third-party penetration test or an independent review.

## Sealing Keys

`StateSealer` protects application/browser values and typed durable protocol records. Permanent TOTP, WebAuthn and issuer state may outlive every browser session. See the [inventory, reseal, verify and retire procedure](https://github.com/revetsec/revetsec/blob/main/docs/sealing-key-lifecycle.md) before rotating a durable store. Protocol flows use separate type labels for their pending state. Whoever holds a sealing key can read every value sealed under it and can create values that every sealer holding it accepts, of every type. Treat a sealing key like a signing key.

- **One key per application.** Do not share a key between applications, or between environments such as staging and production.
- **32 random bytes.** A key is exactly 32 bytes from a cryptographically secure random source, supplied as 44 characters of standard Base64, for example the output of `openssl rand -base64 32`. Keep keys out of source control and load them from a secret store. Revetsec rejects a key whose 32 bytes are all the same, as a placeholder, but it cannot tell a guessable key from a random one.
- **Key IDs are not secret.** Every sealed value carries its key's ID in the clear, so a sealer can pick the one key that opens it. A key ID is 1 to 64 characters of ASCII letters, digits, `.`, `_`, `~` and `-`, such as `2026-09`.
- **Rotate in three phases.** Let each phase reach every instance before the next one starts; otherwise an instance can receive a value sealed under a key it does not hold yet.
  1. Add the new key as a verification key.
  2. Promote it: make it the active key, and keep the old key as a verification key.
  3. Inventory, reseal and verify every retained durable record, settle uncertain effects, and exclude old writers before removing the old opening key. Permanent state never ages out merely because a key is old. Expiry-based retirement applies only to a complete inventory of finite values after their full retention, with all writer/clock/backup obligations satisfied.

  A sealer holds one active key and at most 16 verification keys. Opening a value uses only the key its key ID names; Revetsec never tries the other keys.
- **Compromise closes affected admission.** A disclosed key can decrypt and forge records of every type. Fence affected writers and close serving/recovery admission, remove it from serving acceptance and reconcile through independent trusted recovery. Removal can strand permanent factors, replay/ownership fences and historical backups; recovery may require separately authorized credential revocation/re-enrollment. Do not treat this as merely restarting a login or re-encrypt forged state as trusted. The [recovery procedure](https://github.com/revetsec/revetsec/blob/main/docs/sealing-key-lifecycle.md#compromise-and-old-backups) explains the boundary.

What a sealed value protects, and what it does not:

- Its content is encrypted and authenticated with AES-256-GCM under a key of its own, derived with HKDF-SHA256 from the sealing key and a fresh random salt. It is bound to a context string, to its type label and to an expiry, and it opens for nothing else. Public `unsealResult` returns `StateUnsealResult.Rejected` for invalid or expired state. Protocol services use their documented typed rejection/unavailability outcomes; unreadable durable state never becomes absence.
- Its key ID and its length are visible, and the length gives the exact length of its content in UTF-8 bytes. Pad the content yourself if its length is sensitive.
- It can be opened any number of times until it expires. `StateSealer` keeps no record of the values it opens, so an application that needs a value to be used once must track that itself.
- Expiry is checked against the sealer's `Clock`, so it is only as accurate as that clock.
- Salts and IVs come from the JDK's `SecureRandom`. A virtual machine resumed more than once from the same memory snapshot can repeat them. A repeated salt and IV exposes the values sealed with that pair and lets them be altered; values sealed with any other salt or IV keep their protection.

### Why sealed values carry no key commitment

AES-GCM is not key-committing: someone who knows two keys can build one ciphertext that authenticates under both. That matters to a design that tries several keys on one value, or that lets an attacker choose or influence a key, as with keys derived from passwords. Such designs add a key-commitment block.

Version 1 of the sealed format has none, because neither case applies. Every sealing key is a random secret that only the application holds, and a sealer opens a value with exactly one key, the one its key ID names. So a value that opens under one of your keys had to be sealed with that key. The only party that could build a value opening under two of your keys already holds both, and could seal anything it wanted under either. The format starts with a version byte, which leaves room for a later version with a commitment block.

## OAuth client boundary

`OAuthClient` returns raw access and refresh tokens, not an authenticated identity. Applications must not treat a token response, a token's unverified claims, or the authorization callback as proof of a user identity. The [OAuth client guide](https://github.com/revetsec/revetsec/blob/main/docs/oauth-client.md) describes callback routing, cookies, a shared pending store and application return destinations.

- A callback route passes its fixed registered URI from trusted routing configuration. The client compares that URI with the pending record protected by its authenticated seal or trusted-store integrity before any authorization-server request. An application must not rebuild it from `Host`, forwarding headers or callback data.
- The pending source binds state and the PKCE verifier to the browser. A custom store must remove a record atomically. The in-memory store does so within one process. A sealed cookie can be used by two concurrent callbacks: each may attempt to exchange the same code. Use a durable shared atomic store when client-side at-most-once exchange is required across requests, nodes or restarts. Clear the browser cookie on every callback even when completion fails.
- Pending application data is protected by an authenticated cookie seal or by the trusted store's integrity, then returned after code completion. Store-mode JSON and its browser-binding digest are not a cryptographic authentication mechanism. A `returnTo` value is still subject to an application allowlist before it is saved and again before it causes a redirect. Allowing an arbitrary external URL makes the application an open redirector.
- A present RFC 9207 callback `iss` must match the initiating issuer exactly. If the authorization server advertised that parameter at begin, an absent one is rejected. Multiple authorization servers without mandatory `iss` need distinct registered callback routes. Metadata issuer and endpoint checks are exact, and changed token or authorization endpoints fail before code exchange.
- Metadata and token requests have no automatic redirects, bounded bodies and deadlines. A configured URI policy checks endpoint text, but cannot prevent DNS rebinding by itself; use network egress controls when issuer or metadata URLs are tenant-supplied. Authorization-code exchange, refresh and revocation are sent once, without automatic retry after uncertain outcomes. An injected `HttpClient` must refuse redirects and have no `Authenticator` or `CookieHandler`; those JDK hooks can release credentials to an endpoint or attach ambient cookies. Enforce egress outside those hooks.
- When a provider's discovery address fails with a network error, 429 or 5xx, the last validated document stays in use for up to 12 hours after it expires (`discoveryMaximumStaleness`; at most 24 hours, and zero turns this off). Someone who can block only that address can therefore delay a change the provider announces there, such as a moved endpoint, by at most that long. Any other answer drops the document.

## JSON Web Key Sets

`JwtValidator` verifies JWTs with keys from a `JwksSource`: a `StaticJwksSource` holds keys the application already has, and a `RemoteJwksSource` fetches an identity provider's JSON Web Key Set from its URL and caches it. The [threat model](https://github.com/revetsec/revetsec/blob/main/docs/threat-model.md) describes the fetch rules in full, and [supported algorithms](https://github.com/revetsec/revetsec/blob/main/docs/supported-algorithms.md) the key rules.

- **One source per issuer.** A key source holds no issuer, and a validator trusts every key in it for the tokens of the issuer it expects. Share a source only among validators that expect the same issuer. A key's own `issuer` member binds it further: it verifies only tokens whose `iss` equals it (INV-C6). Microsoft Entra ID's v1.0 and v2.0 tokens have different issuers, and each version needs its own validator and key set; see [supported algorithms](https://github.com/revetsec/revetsec/blob/main/docs/supported-algorithms.md).
- **Tokens never choose a URL.** The key set's URL is fixed when the source is built. A token's `jku` and `x5u` headers are ignored and never fetched, its `jwk` header is refused, and a token cannot make Revetsec fetch anything but that URL (INV-G11).
- **Check where tenant-supplied URLs point.** Revetsec checks only the URL's text: `https`, no user information and no fragment, and the source's `OutboundUriPolicy`. It never resolves a hostname. `OutboundUriPolicy.defaultInstance()` rejects the cloud metadata endpoints it knows as of 2026-09-27 (169.254.169.254 and the rest of 169.254.0.0/16, 100.100.100.200, 168.63.129.16, fd00:ec2::254, fd00:ec2::23, fd20:ce::254, and the names `metadata.google.internal` and `metadata.goog` and every name under them), which is not every such endpoint. `OutboundUriPolicy.publicAddressesOnlyInstance()` also rejects loopback, private and other non-global addresses, and local and special-use names such as `localhost`, single-label names and every name under `internal`, `local` and `arpa`. When key-set URLs come from tenants, use `publicAddressesOnlyInstance()`, and route its `HttpClient` through a proxy that needs no JDK `Authenticator`, enforces the destinations you allow and closes idle connections: only the proxy can stop a DNS name that points inside your network.
- **A hostile endpoint gets a bounded number of requests.** Fetches happen on the calling thread, one at a time per source, each within the source's request timeout. An unknown key refreshes the key set at most once per cooldown, a failed fetch starts a backoff that doubles up to 10 minutes, and no more than two requests start within one cooldown. A source refuses to build with an unknown-key cooldown longer than its minimum time to live (30 seconds and 1 minute by default), so that last limit holds back a call, a refresh after expiry included, only after fetches were cut short, for example by an interrupt. At the defaults, one endpoint that keeps failing gets at most 15 requests in its first hour, and 12 an hour after that. An endpoint that answers with a valid key set between its failures gets those successful requests too, but no more failing ones. Some malformed responses leave a connection open on the JDK, so a hostile endpoint can hold about that many connections open, per source.
- **Stale and removed keys.** While refreshes fail or are held back, an expired key set still answers for the keys it holds, for up to 12 hours by default (`maximumStaleness`; zero turns this off). A key the identity provider removes stops verifying at the first successful refresh after the key set's time to live, at most 6 hours by default. Revetsec has no call that discards a cached key set, so to stop trusting a key at once, build a new source and new validators over it.
- **Keys Revetsec refuses.** A key set's unusable keys are skipped with a reason that the source reports to `JoseObserver.didSkipJwk`, never the whole set: private and symmetric keys, keys for encryption, RSA keys under 2,048 bits or with a public exponent below 65,537, EC points off their curve, weak keys and others. An ML-DSA (`AKP`) key is skipped if it lacks `alg`, carries `priv`, has a `pub` of the wrong length for its parameter set or has at least half of its packed `t1` coefficients within 63 of 0, 512 or 1,023, a narrow check for one known weak shape. On a runtime without ML-DSA, every `AKP` key is skipped, an otherwise usable one as `UNAVAILABLE_ALGORITHM`. An RSA key without `alg`, as Microsoft Entra ID publishes, is used only while exactly one RSA algorithm is allowed.
- **Keep the system clock.** Expiry, cooldown, backoff and staleness follow the source's `Clock`. A clock that stands still never lets a key set expire, so keep `Clock.systemUTC()` outside tests.

## Exceptions and Java Serialization

Revetsec's exceptions are `Serializable`, as every Java `Throwable` is, but Revetsec never deserializes anything. Each exception's constructor enforces its shape: a category, a fixed message, no cause other than the `IOException` behind a transport failure, and no suppressed exceptions. Deserialization bypasses the constructor, and Revetsec cannot check a serialized stream itself, because its source policy bans `ObjectInputStream`. So a crafted stream can produce a Revetsec exception that breaks those rules, for example one with no category or with an arbitrary cause. Do not deserialize Revetsec exceptions, or any other objects, from untrusted data.

## Security Invariants

Revetsec's security invariants are published in this section as the code that upholds them lands, each with a stable ID. The [threat model](https://github.com/revetsec/revetsec/blob/main/docs/threat-model.md) maps each one to the tests and build checks that enforce it, and states its scope; a test checks that every invariant listed here is in that map. The consolidated release review will check the newer OIDC, resource-server, issuer and WebAuthn rows against the final API and claims.

- **INV-G1** Expected untrusted-input failures use the documented sealed results or opaque rejection boundary. Infrastructure, programmer misuse and fatal VM errors retain their documented behavior; only success releases checked values.
- **INV-G2** Size is checked before decoding, at every stage.
- **INV-G3** Nesting depth is bounded by explicit counters.
- **INV-G4** Every attacker-influenced work factor is bounded or unsupported.
- **INV-G5** Verified types, such as a validated JWT and its claims, have no public constructors, builders or static factories: only validation creates them.
- **INV-G6** No constructor, builder or factory yields weaker validation than the defaults. Each relaxation is an explicit compatibility mode that is reported to the observer, and the JOSE `none` algorithm and unsigned tokens are never accepted.
- **INV-G7** Random values Revetsec generates, such as sealing salts and IVs, come from `SecureRandom`.
- **INV-G8** Secrets and MACs are compared in constant time.
- **INV-G9** No secret or personal data appears in any exception or log message, `toString()` or observer event.
- **INV-G10** XML parsing/signature machinery and JCA algorithm names are pinned; JCA signing providers are not pinned. ML-DSA uses each parameter set's own JCA name, and ML-DSA ID-token hashes use `SHAKE256-512`. Provider faults fail closed. Source and JDK-provider tests do not qualify an untested hardware/provider profile.
- **INV-G11** In JOSE validation, token content never chooses an outbound destination, and an unknown key causes at most one refetch of the configured JSON Web Key Set URI per cooldown. The optional OAuth issuer CIMD profile accepts a client metadata URL from `client_id` under its separate address-pinned fetch policy. That document can name a key set only on its own origin. An identity provider's keys are fetched only after the application has said that it trusts the issuer.
- **INV-G12** Message time checks use the configured clock/skew; shared authoritative transitions additionally require admitted store time, durable floors and recovery continuity. Elapsed deadlines use monotonic time.
- **INV-J1** A JWT's signature algorithm must be one the application allows (RS256 alone by default), matched exactly and case-sensitively; `none` cannot be represented.
- **INV-J2** A key serves only the algorithms of its key type and curve, an `AKP` key only the ML-DSA parameter set its required `alg` names, and a public key is never used as an HMAC key.
- **INV-J3** A JSON Web Key is used only for verification, only for its own `alg`, and never when it carries private or symmetric members, `priv` on an `AKP` key included. An `AKP` key without `alg` is never used. An RSA key without `alg` is used only while exactly one RSA algorithm is allowed.
- **INV-J4** A JWT's embedded `jwk` header causes rejection. Its `jku` and `x5u` headers are ignored: they are never fetched and never choose a key. Only a DPoP proof, which is not a token, is verified with the key it carries.
- **INV-J5** Signatures and keys are checked in shape before the JCA sees them: ECDSA signatures are fixed-length with r and s in range, EC keys lie on their curve, RSA keys are 2,048 to 16,384 bits, and malformed, small-order and ROCA-fingerprinted keys are refused. ML-DSA signatures and public keys have exactly their parameter set's length, and ML-DSA keys with at least half of their packed `t1` coefficients within 63 of 0, 512 or 1,023 are refused; this check looks for no other weakness.
- **INV-J6** `crit`, `b64`, `zip` and `cty` headers, encrypted (five-segment) tokens, and duplicate header or claim names are rejected.
- **INV-J7** Compact parsing counts a token's separators before splitting it, and base64url input must be in canonical form.
- **INV-J8** A JWT's `typ` is checked per profile, as a media type compared ASCII case-insensitively.
- **INV-J9** A JSON Web Key Set is bound to one URI and holds no issuer. An unknown key refreshes it at most once per cooldown, for all concurrent callers; a removed key stops verifying; stale keys are served for a bounded time; and a JWT without `kid` needs exactly one compatible key.
- **INV-C1** The OIDC ID-token profile validates signature, exact issuer/audience/client binding, nonce, time and requested authentication context before creating an identity. INV-I1 remains the end-to-end result summary.
- **INV-C2** Present at_hash and c_hash bind the exact access token and authorization code. The left half of the digest follows the signing algorithm; the implemented Ed25519 profile uses SHA-512, and ML-DSA uses the left 32 octets of a 64-octet SHAKE256 output. This rule does not permit c_hash in a refreshed ID token.
- **INV-C3** Authentication exposes the exact validated issuer and issuer-scoped subject. Applications key accounts by that pair and never by email. getEmailVerified is empty unless the claim is a JSON boolean; parsing a present email value does not verify ownership or link accounts.
- **INV-C4** UserInfo is associated only with the exact subject of the original validated ID token, including after refresh; it cannot create an identity from an unrelated subject. INV-I2 also records the separate tenant-policy boundary.
- **INV-C5** A refreshed ID token preserves issuer, subject, audience recipient set and authorized party. Issued-at cannot predate the original; nonce and auth_time may be omitted, a present nonce must match the original, and a present auth_time must be the original or a later one. A later auth_time is not proof of a new sign-in in this application. A refused response releases its refresh token only for revocation; a response whose check could not be finished releases only the refresh token that is now current. Refresh enforces the original flow's saved required ACR acceptance set, separately from ordered request preferences. A restored version-2 reference is nonidentity; version1 requires authentication again; refresh without an ID token creates no new identity, and c_hash is rejected on refresh. INV-I3 summarizes stored continuity.
- **INV-C6** A JSON Web Key with an `issuer` member verifies only JWTs whose `iss` equals it. The one exception is Microsoft Entra ID's exact `{tenantid}` template, which matches only the token's own tenant.
- **INV-O1** OAuth pending state binds the initiated code-flow parameters and browser through a sealed source or atomic store; store consumption is single-use.
- **INV-O2** Every authorization-code flow sends a fresh PKCE S256 challenge and never sends `plain`.
- **INV-O3** A callback issuer matches the initiating issuer exactly; a required issuer cannot be absent, and endpoint changes fail before code exchange.
- **INV-O4** An authorization error surfaces only after local state, browser-binding, route and issuer validation.
- **INV-O5** Token endpoint requests and responses have bounded URI, redirect, media, size and time rules and strict required fields.
- **INV-O6** An omitted token-response scope is interpreted using that request's scopes, never the client's defaults.
- **INV-O7** Basic credentials form-encode the ID and secret before Base64 by default, and secrets never enter request URLs.
- **INV-O8** The OAuth client yields raw credentials, never a verified identity.
- **INV-O9** Metadata issuer matches the configured issuer exactly, and each requestable endpoint passes the outbound URI policy.
- **INV-O10** Introspection authorizes an active result only when active is the JSON literal true. Strings, numbers, null, missing members and malformed provider data do not become active tokens; provider failures remain distinct from a credential rejection.
- **INV-O11** A platform-issued client assertion leaves the process only for the configured issuer's origin, with exactly the configured audience and before its expiry, and is requested once for each POST.
- **INV-O12** The result of a token exchange is an access token only when the server's `issued_token_type` says so and matches the request. Any other token has its own result type, and a mismatch releases nothing.
- **INV-I1** OIDC authentication releases an identity only after ID-token signature, issuer, audience, nonce and time checks bind it to the initiated browser flow.
- **INV-I2** UserInfo and Microsoft Entra tenant policy cannot substitute another subject or tenant for the authenticated ID token.
- **INV-I3** Refresh and restored OIDC session references remain bound to the original issuer, client and authenticated subject.
- **INV-OL1** Fresh logout hints originate only from genuine authentication or refresh by the exact client. Explicit restoration of protected retained hints checks structure/continuity and creates no identity; preparation binds the exact original reference before provider work.
- **INV-OL2** Prepared logout credentials are emitted only by explicit request getters. Pending-save uncertainty grants no delivery permission or retry; applications must authorize local POST/CSRF and close the local session before provider preparation, without reattaching it after failure.
- **INV-OL3** A logout return is payload-free correlation only: strict state-only parsing, exact trusted callback, browser binding and time checks apply. Atomic-store consumption has one winner; uncertain consumption is indeterminate. Cookie clearing alone does not provide atomic single use or permission to delete a newer login.
- **INV-R1** A syntactically parsed bearer token is not authorization; resource validation checks signature or active introspection, issuer, audience, time and application scopes.
- **INV-R2** Introspection failures do not create active tokens. Request-specific client errors do not disable the endpoint for other tokens; shared health backoff opens immediately for 401/429, or after three transport or 5xx failures within one cooldown window with no valid response in between. Blocked callers receive fresh infrastructure failures rather than another request's endpoint rejection.
- **INV-O13** A DPoP-bound access token is accepted only with one fresh proof for this method, URI and token, signed by the key the token is bound to, and each proof is accepted only once among validators that share a replay cache and a proof window. The bearer validators refuse every key-bound token.
- **INV-A1** Authorization-server requests bind registered clients, exact redirects, S256 PKCE, resources and browser consent before issuing a code.
- **INV-A2** Code, refresh and revocation transitions use authoritative conditional commits; failed or uncertain writes release no new credential or authentication proof.
- **INV-A3** Issuer signing keys are checked before use, public metadata exposes no private key, and publication/retirement windows govern signing.
- **INV-A4** A request to the token or revocation endpoint authenticates its client in one way only, a client secret is never ignored, and a one-use assertion is marked as used in the same commit as the change that it permits.
- **INV-A5** An identity assertion counts only from an issuer and tenant that the application trusts, for this issuer and the client that proved itself, and only once. Its grant is bound to that assertion, its user and its client, and never has a refresh token.
- **INV-A6** A client ID acts for users, gets tokens as a machine or checks tokens, never more than one of these. A resource serves users or machines, and the token of one is never accepted as the token of the other.
- **INV-A7** The token of a machine has its own lifetime limit, and once revoked it never becomes valid again. Every online check compares it with the current registration of its client.
- **INV-W1** WebAuthn registration and assertion verification bind the exact RP ID, origin, challenge, browser ceremony, the user presence and user verification that the ceremony requires, and the credential signature.
- **INV-W2** Ceremonies are single use and account-bound; sensitive reauthentication requires the expected ceremony kind, user handle and action purpose.
- **INV-W3** Credential transitions use conditional store writes and a recovery admission gate; unknown outcomes do not release authentication proof.
- **INV-WA1** WebAuthn binds the configured HTTPS origin exactly, with RP-host or dot-delimited child hosts, RP-ID hash, ceremony type/challenge, browser/namespace and expiry. An origin allowlist is not wildcard trust; unlisted descendants, suffix lookalikes, HTTP/IP origins and cross-origin contexts reject. Only the RP ID `localhost`, which the application selects for development, also accepts plain HTTP, at that exact host.
- **INV-WA2** Assertion verification uses the authoritative stored key and selected algorithm, the exact authenticatorData/clientDataJSON hash and bounded key/signature shapes. Browser input cannot substitute another key or algorithm. Local JCA tests do not qualify hardware/provider behavior.
- **INV-WA3** Passkey registration, sign-in and reauthentication require user presence and user verification, a resident-key enrollment request, user-handle/credential ownership and the pinned account/action for reauthentication. A passkey registration that the browser reports as not discoverable rejects; a missing report leaves discoverability unknown. Two registrations ask for less and record it: an automatic passkey after a password sign-in needs neither flag, and a security key as second factor needs user presence only. An imported credential keeps these rules for every later use; an import itself yields no proof and starts with user verification not established unless the old system recorded it. Options, unsigned client extension results and parsed browser carriers are not authentication proofs.
- **INV-WA4** Challenge consumption and required credential/counter state commit atomically under exact conditions before proof release. No-effect failures, unknown effects and confirmed commits requiring reconciliation have distinct outcomes; a later matching row cannot turn an unknown outcome into success.
- **INV-WA5** Raw JSON/base64url/CBOR/COSE inputs have byte, length, nesting and work bounds. Duplicate, truncated/trailing, inconsistent-identifier and unsupported structures reject before proof. Parser and fixture evidence does not qualify an untested browser extension profile.
- **INV-WA6** Backup flags and signature counters follow the explicit stored-state policy only after valid signature verification. An import takes the counter as the floor for the next use; backup eligibility that the old system did not record is stored as unknown and fixed by the first use with a valid signature. Permitted synced/zero-counter cases do not establish clone detection from a counter alone.
- **INV-WA7** Only successful service results release a verification proof; failed or reconciliation outcomes release none. Diagnostics/observers redact browser payloads and credential/account identifiers. The protocol uses public keys and authenticator outputs; it does not request biometric data or private keys.
- **INV-WA8** Authoritative account/credential records prevent reassignment; removal keeps a permanent tombstone and fences pending assertions. An import only adds a credential: it never replaces, reassigns or revives one, and it cannot check that a row of the old system is true, so it belongs in an operator's job and never behind a web request. Recovery and time admission remain required. These local/reference-store tests do not qualify an application durable backend, cross-node restart, rollback/restore control, trusted startup UTC or physical-authenticator profile; those deployment obligations remain open until separately qualified.
- **INV-WA9** AAGUID and backup metadata are bounded stored facts released only with successful WebAuthn proofs. Under none attestation, AAGUID is display-only and cannot authorize an account or authenticator model. Applications own credential labels/timestamps and refresh their own rows from success results rather than treating a listing as a metadata authority.
- **INV-WA10** Each ceremony kind completes only through its own method and yields only its own proof type. A credential registered as a security key is stored as second-factor-only and never completes a sign-in or reauthentication. A second factor needs user presence and a credential of the account whose first factor the application verified. After a passkey sign-in, that passkey is refused as the second factor, and so is another passkey whose own user verification is not established; a removed passkey starts and completes none. A passkey whose user verification is not established signs in and says so, and cannot complete a reauthentication until a verified registration, the record of the system that it was imported from, or the application, after another factor, establishes it.
- **INV-WA11** A passkey sign-in that waits for another factor can leave the process only as a sealed value of its own type, and nothing turns that value back into a proof. It opens only with the same browser binding, namespace, RP ID and sealing key, and for ten minutes after the sign-in, however often it was sealed. The sign-in time comes from the store commit. The opening node can be up to five seconds behind the store and expiry rounds up to a whole second, so the value can last up to six seconds longer. It finishes only the sign-in of its own account: each use needs another factor that the application or a new single-use ceremony verified, and checks in the store that the passkey and the account are still active. The result names no account, so the application signs in the account whose handle it passed and never one that the browser can change. The value is not single-use. Whoever has both the value and the browser binding can stand in for the passkey step until it expires, so the application keeps the binding on the server and deletes both when the sign-in ends. An application without session storage can keep them in a cookie that it encrypts and authenticates itself; a copy of that cookie then works like a copied session cookie until the value expires.
- **INV-HTTP1** Browser request-origin admission preserves raw header multiplicity, rejects malformed/duplicate metadata, and requires same-origin/user-initiated fetch metadata or an exact configured origin for unsafe methods. Missing metadata is rejected unless an observable compatibility option is selected. This remains one admission layer, not a replacement for host, session, action-token or CSRF controls.
- **INV-SEC1** New password hashes use bounded Argon2id work; stored parameters are checked before KDF work, pepper policy fails closed, and legacy bcrypt/PBKDF2 paths verify only.
- **INV-SEC5** Confirmed TOTP factors and one-use recovery codes use atomic, epoch-fenced transitions; an import from another system only adds a factor and is no proof that the user holds the authenticator; uncertain or stale-gate outcomes release no factor proof or recovery plaintext.
- **INV-S1** SAML XML parsing refuses DTDs and verification reads the original parsed DOM.
- **INV-S2** Successful SAML Responses have exactly one direct Assertion or EncryptedAssertion and no hidden second assertion.
- **INV-S3** Duplicate IDs are rejected document-wide; the selected signature target must resolve to its exact DOM node.
- **INV-S4** XML signatures have the expected SAML position, same-element reference, transforms, algorithms and safe KeyInfo shape.
- **INV-S5** Authenticated result values come from verified elements; unsigned Response fields cannot establish identity.
- **INV-S6** Only configured IdP signing keys are trusted, with bounded rollover.
- **INV-S7** Every present signature verifies and the consumed assertion is covered by a signature and checked digest input.
- **INV-S8** Security-sensitive scalar values reject element children; complex attributes remain typed as complex values.
- **INV-S9** A bearer SubjectConfirmation binds ACS, expiry and the initiated request when applicable.
- **INV-S10** Conditions enforce time, audience and unknown-condition policy.
- **INV-S11** Issuer, destination, IdP connection, browser pending state and RelayState are bound.
- **INV-S12** A required replay cache marks a scoped assertion key only after all other checks.
- **INV-S13** Unsolicited responses require explicit enablement and never use RelayState as a redirect target.
- **INV-S14** GCM decryption authenticates its tag; CBC requires a verified signature over the whole Response or LogoutRequest and explicit IdP mode.
- **INV-S15** SSO responses use bounded POST decoding and SLO uses bounded Redirect or dedicated POST logout decoding.
- **INV-S16** Generated SAML XML and HTML are escaped and POST form actions use HTTPS.
- **INV-S17** Disabled JVM-global XML-signature secure validation requires an observed, explicit SP builder acknowledgment; Revetsec pins its verification context and allowlists.
- **INV-S18** Message-content traversal avoids XPath and `getElementsByTagName`.
- **INV-S19** SLO accepts only authenticated Redirect or POST messages, with raw query signatures or exact-root XML signatures, validation before conditional atomic pending consumption, and a shared atomic replay domain retained through every supported age/skew policy.
- **INV-L1** The JAR has zero compile or runtime dependencies, and needs no JDK modules other than `java.base`, `java.net.http`, `java.xml`, `java.xml.crypto` and `java.logging`.
- **INV-L2** No `ObjectInputStream`, reflective deserialization or scripting.
- **INV-L3** The published test kit is a separate artifact. The Revetsec JAR and its POM never name it, and nothing in the JAR leads to it.
- **INV-M1** Filter grammar, precedence and bounds are enforced.
- **INV-M2** PATCH shape and mutability are enforced; a failed operation publishes no partial candidate.
- **INV-M3** Resource id is server-issued and externalId remains opaque.
- **INV-M4** Returned-never fields cannot be rendered, filtered or sorted.
- **INV-M5** Missing core schemas, unknown attributes and duplicate names reject by default.
- **INV-M6** Paging is normalized and capped; unsupported sort requests reject explicitly.
- **INV-M7** Fixed SCIM errors carry a string status and do not echo request data.
- **INV-M8** Protocol names use ASCII folding; untrusted JSON values are not hash keys for matching.
- **INV-M9** Multi-valued attributes have at most one true declared BOOLEAN primary.
- **INV-M10** Unsupported or disallowed filters reject and are never ignored.
