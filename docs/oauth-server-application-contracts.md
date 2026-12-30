# OAuth authorization-server application guide

<a id="oauth-authorization-server-application-contracts"></a>

`com.revetsec.oauth.server` implements an application-integrated OAuth issuer. It serves applications in which users sign in, with authorization codes and strict refresh rotation, and machine clients that get tokens for themselves. It also has revocation, resource introspection, online access-token validation, metadata/JWKS publication, opt-in client-ID metadata documents (CIMD) and opt-in [enterprise-managed authorization](enterprise-managed-authorization.md) (ID-JAG). Core ships no issuer store. Your application implements `OAuthAuthorizationServerStore`; the stores in this repository are unpublished examples. Running several nodes on one shared store needs trusted time and recovery procedures that you test in your own deployment. See [shared-clock storage and consumer rules](shared-clock-stores.md), and use matching core, adapter and store versions.

The application supplies users, login/session handling, CSRF defenses, permission decisions and storage. Revetsec's issuer validates the protocol, binds those decisions and manages credentials. An application decision is trusted configuration, not a Revetsec-verified authentication proof.

| Application task | Start here |
| --- | --- |
| Configure shared instances, keys and bounds | [Configure the issuer](#configure-the-issuer) |
| Register browser/resource clients or opt into CIMD | [Register and resolve clients](#register-and-resolve-clients) |
| Let clients sign in with a key instead of a secret | [Authenticate clients with their own key](#authenticate-clients-with-their-own-key) |
| Authenticate the browser and complete consent | [Authorize a browser](#authorize-a-browser) |
| Exchange a code and rotate refresh credentials | [Issue and refresh tokens](#issue-and-refresh-tokens) |
| Give machines, such as SCIM provisioning services, tokens for themselves | [Issue tokens to machine clients](#issue-tokens-to-machine-clients) |
| Let a customer's identity provider authorize clients, without a browser | [Enterprise-managed authorization](enterprise-managed-authorization.md) |
| Validate resources, revoke grants and emit responses | [Operate the issuer](#operate-the-issuer) |
| Initialize a genuinely new namespace, restore or migrate | [Manage storage and recovery](#manage-storage-and-recovery) |
| Change configuration across nodes | [Roll out configuration changes](#roll-out-configuration-changes) |
| Qualify the actual deployment | [Deployment obligations and evidence](#deployment-obligations-and-evidence) |

<a id="public-authorization-server"></a>

## Configure the issuer

Use one shared `OAuthAuthorizationServer` per exact issuer and application store/key/admission/policy configuration. Configure its builder during application startup, not for each request. The builder snapshots values; repositories, stores, key providers, clocks and callbacks remain application-owned references and must satisfy their thread-safety and budget contracts. The issuer is an OAuth authorization server, not an OpenID Connect provider: it does not issue ID tokens or provide dynamic client registration. It offers authorization codes, refresh tokens, client credentials and identity assertions (ID-JAG), and no other grant.

At startup, `OAuthAuthorizationServer.Builder.configurationDiagnostics()` can
report missing and incompatible settings together as fixed codes. See
[builder configuration diagnostics](builder-diagnostics.md). An empty result is
a construction check, not permission to admit traffic or a provider-health test.

The following construction example assumes application-supplied `clients`, `store`, `signingKeys`, `stateSealer`, `grantPolicy` and `workerClock`. It does not initialize the issuer or demonstrate a production backend:

```java
OAuthAuthorizationServer server = OAuthAuthorizationServer
    .withIssuer("https://issuer.example")
    .authorizationEndpoint(URI.create("https://issuer.example/authorize"))
    .tokenEndpoint(URI.create("https://issuer.example/token"))
    .jwksEndpoint(URI.create("https://issuer.example/jwks"))
    .revocationEndpoint(URI.create("https://issuer.example/revoke"))
    .introspectionEndpoint(URI.create("https://issuer.example/introspect"))
    .clientRepository(clients)
    .store(store)
    .signingKeys(signingKeys)
    .stateSealer(stateSealer)
    .resources(Map.of("https://api.example/mcp", Set.of("read", "write")))
    .grantPolicy(grantPolicy)
    .clock(workerClock)
    .build();
```

| Setting or dependency | Application contract |
| --- | --- |
| Issuer and token/JWKS routes | Required exact issuer and distinct same-authority routes; request Host/Forwarded headers never select authority. No routes are inferred. |
| Authorization route, grant policy and resource map | Required together if users sign in. An issuer for machine clients alone leaves all three out, and refresh tokens, CIMD and the loopback options off; `getAuthorizationEndpoint()` is then empty. Supply continuing permission decisions in the policy. |
| `clientCredentialsResources` | Optional, default none. The resources and scopes for [machine clients](#issue-tokens-to-machine-clients). List any overlap with `resources` in `sharedResources`. |
| `sharedResources` | Exact identifiers in both maps. Empty or null disables sharing. One shared identifier counts once against `maximumResources`. |
| Client repository, authoritative store, signing-key provider and state sealer | Required; null clears the requirement and makes build fail. Supply managed keys and admitted-time atomic persistence. A volatile example store is not a durable deployment. |
| Revocation and introspection routes | Optional; null means absent. Refresh defaults off. Enabling refresh requires a revocation route plus client and application approval. |
| Worker clock | Defaults to system UTC; used for worker health, provisional key history and optional CIMD freshness. It never substitutes for admitted store time or initializes durable floors. |
| Client assertion algorithms | Empty by default, which refuses every client assertion. A nonempty set lets clients [authenticate with their own key](#authenticate-clients-with-their-own-key). |
| Identity assertion policy | Disabled by default. `OAuthIdentityAssertionPolicy` lets clients exchange the assertion of a customer's identity provider for an access token; see [enterprise-managed authorization](enterprise-managed-authorization.md). Together with CIMD it requires client assertion algorithms. |
| CIMD, observer and outbound policy | CIMD defaults disabled, observer defaults silent, and outbound requests go to public addresses only. That also covers the discovery documents and keys of identity providers. Runtime-floor acknowledgment matters only for CIMD and for an identity assertion policy with a resolver, and has no issuer acknowledgment hook; see the [compatibility registry](compatibility-modes.md#acknowledgeunpatchedruntimetrue). |
| Loopback and localhost options | All default off and remain separate. HTTP numeric-loopback issuer routes, native IP-loopback client redirects, exact localhost redirects and port-less localhost any-port matching each require their own applicable opt-in. |

Build does no repository/store/key-provider/grant-policy/resolver callback, worker-clock sampling, network I/O, signing or owned thread startup. Enabling localhost any-port redirects emits its explicit construction observer event. A successful build does not establish trusted startup time, initialize persistence, open serving admission or qualify the backend. See the [complete builder contracts](../src/main/java/com/revetsec/oauth/server/OAuthAuthorizationServer.java) and the [self-issued application](../examples/self-issued/README.md), whose volatile state and fresh-namespace limits remain explicit.

### Values, bounds and diagnostics

Collections replace complete values and are copied at setter time; nested scope sets are immutable. Client/resource/scope identifiers retain exact String spelling. Redirects retain each URI's original `toString()` spelling: `URI.equals()` is unsuitable for protocol identity. Resource identifiers are absolute URIs without fragments; they are never URLs to fetch.

A resource without a path has two spellings, `https://mcp.example.com` and `https://mcp.example.com/`, and URL libraries often add the slash. For an `http` or `https` resource whose path is empty or exactly `/`, a client may therefore name either spelling in an authorization request, code exchange, refresh or revocation. The issuer uses the spelling in `resources(...)` or `clientCredentialsResources(...)` for the interaction, the grant, the token's `aud` and introspection. Use that spelling in client registrations, in `introspectionResources`, in `validateAccessTokenResult` or `validateClientAccessTokenResult` and in your resource servers and their metadata. Nothing else is normalized: a different host case, port, query or any other path is a different resource. `build()` refuses two configured resources that differ only in that slash, in the letter case of the scheme or host, or in a default port, because people take them for the same. [Identity assertions](enterprise-managed-authorization.md#what-revetsec-checks) ignore these differences, because administrators type the address by hand. If you change the configured spelling later, existing grants belong to the old one and users must authorize again.

HTTPS redirects have no userinfo, fragment or wildcard. Preexisting query parameter names `code`, `state`, `iss`, `error`, `error_description` and `error_uri` are rejected, including percent-encoded names. Only exact HTTP `127.0.0.1`, `[::1]` and `localhost` configurations are representable. Their use requires separate explicit server opt-ins; registration alone enables no loopback feature. Endpoint admission enforces the IP-literal port exception, exact localhost policy and the separately enabled port-less localhost port exception.

Carrier ceilings support the approved configurable server maxima: 4096 UTF-16 code units for client ID/name/version, 1024 for subject, 65536 for URI spelling, 64 redirects, 1024 resources, 128 scopes per resource and 128 ASCII characters per scope. Each collection's resource/scope or redirect spellings also have a 131072-byte UTF-8 aggregate ceiling. These are construction bounds; operations must apply the configured narrower request, response and sealed-record limits. Invalid supplied values throw fixed `IllegalArgumentException`; a missing required builder value throws `IllegalStateException`; null required-primary arguments throw `NullPointerException`. Nullable setters clear required settings or reset the documented defaults.

Value and builder `toString()` methods redact identifiers, display names, configuration versions, subjects, scopes, handles and callbacks. Explicit data getters remain sensitive application data. The package adds no runtime dependency. Construction performs no repository, store, signing-key, grant-policy or address-resolver callbacks, worker-clock sampling, network I/O, signing or owned thread startup. The explicit exception is `OAuthServerObserver.didEnableLocalhostAnyPortRedirects()` after a successful build with that option enabled; it follows the observer's containment rules.

### Issuer signing keys and public metadata

`OAuthIssuerSigningKey.fromRsaKeyPair` checks an RS256/RSA public projection locally without signing,
encoding private material or exposing a private-key getter. Mismatched pairs fail during actual bounded
signing or warm-up. `OAuthIssuerKeySnapshot.withActiveKey` builds an immutable active/public key declaration;
`generation` and `publishedAt` are required, null clears them, and null maps reset empty. An equal duplicate
of the active public key is accepted; another key under that ID is rejected. Public projections, maps and
retirement declarations are snapshotted. At most 100 keys and 128 KiB of aggregate configuration are accepted.
The application supplies `OAuthIssuerKeyProvider`, or uses `fromSnapshot` for a fixed declaration.
The [cross-process key lifecycle recipe](oauth-server-key-lifecycle.md) specifies durable publication and
retention facts, staged activation, conservative restart waits and recovery of missing history.

The provider is trusted infrastructure: it owns durable key history, publication to independent resources,
never reusing an identifier for different material, and overlap across nodes, restarts and in-flight operations.
Construction performs no provider lookup or signing. Operations fetch a fresh snapshot on the caller thread
under the original shrinking deadline. Provider faults, null, interruption and exhausted budgets fail closed;
fatal VM errors propagate. A generation's facts remain immutable. Every new generation has a strictly later
publication instant, and signing waits the configured public metadata HTTP cache max-age after publication. Delaying
or cancelling a retirement is allowed; moving it earlier is rejected. A key without a retirement declaration
cannot disappear from the next observed snapshot unless `compromisedKeyIds` lists it. That declaration
[withdraws a stolen key at once](oauth-server-key-lifecycle.md#replace-a-compromised-signing-key), whatever its
boundary and reservations. Declared removal also waits through all locally reserved
access expiries plus skew, deadline and metadata cache margins. Failed signing may conservatively reserve an
unused horizon. This observed guard is bounded by the retained public set; it is not a durable history or proof
of actual external publication. Initial snapshots and safely retired identifiers remain application obligations.

Managed internal issuance checks publication, reserves retention, signs and verifies the pair, then reloads
and checks public overlap before preparing a response or committing issuance. Signing, post-sign retirement and managed proof/status/revocation phases use their actual session authority. Worker/provisional metadata history and admitted lifecycle history are separate; a fast metadata call cannot move a later admitted signing or proof floor. A failed check leaves the unused
code and ledger unchanged. Online status loads checked public keys for the existing uncached atomic status
barrier. Neither ordinary rotation nor withdrawal of a stolen signing key advances the issuer epoch. A restored store, or
a compromised store, sealing key or host, still requires explicit issuer revocation and reconciliation of
uncertain outcomes.

Internal metadata preparation preserves the exact configured issuer and inserts the RFC 8414 well-known
path before its tenant path, removing a terminating slash only for discovery location construction. Trusted
configured endpoints supply authority. Metadata advertises code, S256, `none`, `client_secret_basic` and
`client_secret_post` authentication, configured refresh/revocation/introspection, the `client_credentials` grant when it is configured, and the
scopes of `resources(...)`. Scopes offered exclusively to machine clients are omitted, so that applications for users do not request
them. With `clientAssertionAlgorithms` set, it adds `private_key_jwt` and the selected algorithms for the token and
revocation endpoints. With an identity assertion policy, it adds the grant type
`urn:ietf:params:oauth:grant-type:jwt-bearer` and, in `authorization_grant_profiles_supported`, the ID-JAG profile.
An issuer without browser sign-in leaves out the authorization endpoint, response types, S256 and `none`. The token
endpoint checks requests against the same list of grants. Introspection advertises `client_secret_basic` only. Metadata does not advertise OP/ID tokens, dynamic client
registration or any other grant. CIMD support is advertised only when enabled. JWKS contains only checked RSA public n/e, identifiers,
RS256 and verification use. GET/HEAD responses have copied bounded bytes, finite public max-age, must-revalidate
and a representation ETag. Unsupported methods receive an empty no-store 405 with Allow: GET, HEAD. Conditional
request handling remains application-owned; the engine prepares bounded route responses.

The `OAuthAuthorizationServer.Builder.publicMetadataHttpCacheMaxAge(...)` setting supplies the HTTP
`Cache-Control: max-age` value for both public metadata and JWKS responses. It defaults to 60 seconds,
accepts durations from zero through five minutes inclusive, and resets to the default when passed null.
Headers use whole seconds through `Duration.toSeconds()`; publication waits and retention calculations
use the exact configured duration. This setting does not load or refresh keys. The application remains
responsible for publishing the provider's declared key snapshot before its publication wait begins.

## Register and resolve clients

### Register a browser client

```java
OAuthServerClientRegistration client = OAuthServerClientRegistration
    .withClientId("desktop-client")
    .redirectUris(List.of(URI.create("https://client.example/callback")))
    .allowedScopesByResource(Map.of("https://api.example/mcp", Set.of("read", "write")))
    .configurationVersion("v1")
    .build();

OAuthServerClientRepository clients = (clientId, remainingTime) ->
    clientId.equals(client.getClientId()) ? Optional.of(client) : Optional.empty();
```

Public authentication, authorization-code permission, and no refresh permission are the defaults. The configuration version is required. Keep it for ordinary edits and change it when the client must sign in again for everything; see [Registration edits](#registration-edits). Registry absence means a genuinely unknown client. A callback that throws, returns null or exceeds its cooperative budget is an infrastructure fault. Revetsec cannot forcibly interrupt an arbitrary synchronous app callback.

Confidential registrations use `OAuthServerClientAuthentication.fromClientSecretVerifier(verifier)` with an application-owned `OAuthClientSecretVerifier`. The client sends its secret to the token and revocation endpoints in one of two ways, and it can change between them at any time:

- `client_secret_basic`: the client ID and secret in the `Authorization: Basic` header. The client may also send its `client_id` in the form body if it exactly equals the client ID in the header; any other value is refused.
- `client_secret_post`: `client_id` and `client_secret` in the form body.

Introspection accepts the Basic header only. A request with more than one kind of client authentication is refused as `invalid_request` before the client is looked up, and so is a `client_secret` in the query. The issuer decodes the secret to bytes, gives your verifier a copy for each attempt and overwrites every copy afterwards. The app performs constant-time verification and must not retain those bytes. Construction never calls the verifier.

Request bodies of both endpoints can contain secrets, codes and tokens. Do not log them, and check that your proxy, web framework and error reports do not either.

The issuer refuses an unknown client ID without calling a verifier. The response is the same as for a wrong secret, but it comes sooner if your verifier is slow, which shows which client IDs exist. Client IDs are not secrets, so this matters mostly if the names of your machines or customers must stay private. Generate long random client secrets. A fast hash and a constant-time comparison are then enough, and a slow password hash adds no protection. Limit the rate of requests to these endpoints.

### Authenticate clients with their own key

With `private_key_jwt` a client signs a short-lived assertion (a JWT) with its private key for each request. Your
server only holds the public key, so there is no shared secret to store, leak or rotate by hand.

Turn it on by choosing the signing algorithms, and register the client with its public keys:

```java
OAuthServerClientRegistration client = OAuthServerClientRegistration
    .withClientId("backend-client")
    .authentication(OAuthServerClientAuthentication.fromJwksSource(clientKeys))
    .redirectUris(List.of(URI.create("https://client.example/callback")))
    .allowedScopesByResource(Map.of("https://api.example/mcp", Set.of("read")))
    .configurationVersion("v1")
    .build();

OAuthAuthorizationServer.Builder issuer = OAuthAuthorizationServer
    .withIssuer("https://issuer.example")
    .clientAssertionAlgorithms(Set.of(JwsAlgorithm.ES256, JwsAlgorithm.RS256));
```

`clientKeys` is a `JwksSource`: use `StaticJwksSource` for keys you received once, or one shared `RemoteJwksSource` per client
for keys at an address you configured. The issuer does not check who owns that address. The default set of algorithms is
empty: the issuer then refuses every client assertion and does not offer the method in its metadata. RSA, ECDSA and
Ed25519 algorithms are possible. HMAC and ML-DSA are refused with `IllegalArgumentException`.

The client sends `client_assertion_type` with the value `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and the JWT as
`client_assertion` in the form body of the token or revocation endpoint. `client_id` is optional there; if it is sent, it
must name the same client. An assertion must meet all of these rules:

| Part | Rule |
| --- | --- |
| `iss` and `sub` | Both are the client ID. A JWT that a platform issued for a workload, such as a Kubernetes or cloud identity token, is refused. |
| `aud` | Exactly your issuer identifier and nothing else, as [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html) requires. The URL of the token endpoint is refused. |
| `exp` | Required, and at most one hour from now. `nbf` and `iat` are checked if present. The configured `clockSkew` applies. |
| `typ` header | `client-authentication+jwt`, `JWT` or absent. |
| Signature | Made with one of the client's current keys and an algorithm that you selected. Keys or key addresses in the header of the JWT are never used. |

Each assertion works once, and must still be valid, including the local clock skew, when the store commits the result.
The proof of use is stored with the result. A result that was committed in time is sent even if the assertion ends
meanwhile. A client must therefore sign a new assertion for every request, also when it repeats one. A copy of a request that was already
processed is refused before anything else happens: it cannot get a token, and it does not end the grant of the
client, as reuse of a code or refresh token otherwise would. If a request fails for another reason, the assertion
may be usable again until it expires.

A registration with a key accepts nothing else, and a registration with a secret accepts no assertion. To move a client from a
secret to a key, change its registration and its configuration at the same time. Its grants continue. Keys can change at
any time without an effect on grants: publish the new key, let the client use it, then remove the old one.

A refused assertion gets `400 {"error":"invalid_client"}`, whatever is wrong with it.
`OAuthServerObserver.didRejectAssertion` tells you which part was wrong, so that you can help the owner of the client:

| Reason | Usual cause |
| --- | --- |
| `MALFORMED` | It is not a signed JWT, a claim is missing, or its type is for something else. |
| `CLIENT_MISMATCH` | `iss`, `sub` and `client_id` do not name one client, or this client does not use a key. A metadata document that also permits a public client and names an algorithm that you did not select counts as one without a key. |
| `AUDIENCE` | It is for another issuer, for the token endpoint URL or for several audiences. |
| `TIME` | It has expired, lasts longer than an hour, or a clock is wrong. |
| `KEY_OR_SIGNATURE` | The algorithm is not selected, the key is not published, or the signature is wrong. |
| `REPLAYED` | It was used before. One of these can be a client that repeats its request. Many can be an attack. |

The method is called only if the assertion itself is the cause. It is silent if the client ID is unknown
(`UNKNOWN_CLIENT`), and if a [metadata document](#clients-that-a-metadata-document-describes) is missing or refused, for
example because its `jwks_uri` has another origin (`INVALID_CLIENT`). Look at the document then.

If the address of a registered client's keys does not answer, the request fails with `SERVICE_UNAVAILABLE` and 503. It is
not a rejection and uses nothing up.

#### Clients that a metadata document describes

A client with a [metadata document](#opt-in-client-metadata-configuration-and-admission) can use a key too, if both settings are on. The
method follows from the document and from your setting together:

| The document supports | Your setting is off | Your setting is on |
| --- | --- | --- |
| `none` only, or names no method | Public client | Public client |
| `private_key_jwt` only | Refused | The key is required |
| Both | Public client | The key is required |

A document supports what `token_endpoint_auth_method` and `token_endpoint_auth_methods_supported` name. If it also names a
`token_endpoint_auth_signing_alg` that you did not select, the issuer treats it as if your setting were off.

Once the key is required, a token request that only names the client is refused. So is a revocation request for a grant that
the client used with its key.

The document must contain the keys in `jwks`, or name their address in `jwks_uri`. The address must have the same
scheme, host and port as the client ID. The issuer fetches it like the document itself: only from public addresses,
without redirects or credentials, and at most 64 KiB. It keeps the keys of up to 128 clients in memory, for as long as
the HTTP response allows within the default freshness limits of [`RemoteJwksSource`](../src/main/java/com/revetsec/jose/RemoteJwksSource.java).
The issuer never uses expired client metadata keys. If the keys cannot be fetched, the
request fails with `CLIENT_METADATA_UNAVAILABLE` and 503, and an unused code can still be exchanged later. After a failed
fetch from a `jwks_uri`, the issuer waits 30 seconds before it tries again. It waits up to 5 minutes if failures repeat, or
if a 429 or 503 response asks for it with `Retry-After`. Until then, requests that need these keys fail in the same way.

Anyone can write an assertion with any client ID in it. The issuer therefore checks everything that it can
check without the network first, and reads the store. It fetches something only if the request has a live
code, refresh token or access token that it gave to exactly that client, or an unused
[identity assertion](enterprise-managed-authorization.md#what-the-client-needs) of an identity provider that you trust, which
names the client. A sign-in request reads the document, as before, but not the keys.

#### Before you turn it on

Products choose their method from your metadata, so this setting changes what existing clients do:

- **Claude:** when your metadata offers metadata documents and `private_key_jwt`, Claude uses another client ID,
  `https://claude.ai/oauth/mcp-oauth-client-metadata/confidential_client`. This is what Anthropic's documentation for
  [enterprise-managed authorization](https://claude.com/docs/connectors/building/enterprise-managed-auth) says. It also says that
  enterprise sign-ins stop until an administrator enters the new client ID. Grants belong to a client ID, so
  a user whose Claude connection changes to the new one signs in again. Its document names ES256. Other Claude sign-ins can
  change too; see [Claude's authentication page](https://claude.com/docs/connectors/building/authentication).
- **ChatGPT:** its [document](https://chatgpt.com/oauth/client.json) supports both methods, so ChatGPT keeps its client ID and
  needs its key from then on. OpenAI's [authentication guide](https://developers.openai.com/plugins/build/auth.md)
  describes the choice. Its document names RS256. Existing grants continue.

Select both ES256 and RS256 if you support both products. If you list clients by ID, for example in a
grant policy or in an administrator's settings, add the new ID first. Vendors can change their documents, so read the current
ones. Neither vendor documents the lifetime of its assertions or whether it uses one twice, so test each
product against your server before you turn this on for everyone.

Turning the setting on keeps the grants of clients that were public until then. Turning it off again does not: a grant that was used
with a key is refused without one, and those users sign in again.

After you restore the store from a backup, the newest proofs of use can be missing. Keep the token and revocation endpoints
closed for one hour plus twice the `clockSkew` after the restore. An assertion that was used before cannot come back after that.
This is also long enough for [identity assertions](enterprise-managed-authorization.md).

A client assertion is the client's own: it names the client as `iss` and `sub`. A token that a cloud platform or an identity
provider issued *about* the client is refused here. An identity assertion is for a user and is sent in another parameter; the client still has to prove itself.

### One role for each client ID

`build()` refuses a registration that mixes these roles:

| Role | Settings |
| --- | --- |
| An application that acts for its users | `authorizationCodePermitted` (the default), `refreshTokenPermitted`, `identityAssertionPermitted` or several of them |
| A machine that gets tokens for itself | `clientCredentialsPermitted`, for exactly one resource with at least one scope. It must be confidential. |
| A resource server that checks tokens | `introspectionResources`. It must be confidential. |

A resource server needs a client secret, because introspection accepts only the Basic header. The other roles can use a secret or a key.

A program that needs two roles gets two client IDs with different credentials. Whoever steals the secret that can check tokens then cannot get tokens with it. `identityAssertionPermitted` also needs a confidential client, and it has an effect only with an [identity assertion policy](enterprise-managed-authorization.md).

Register a resource server with `authorizationCodePermitted(false)` and the resources whose tokens it may check in `introspectionResources`. It needs no browser callback.

A registration without any permission is valid too: use it to switch a client off. If the client ID is a URL, do not delete its registration instead: while metadata documents are enabled, the client would continue with its document. While the code permission is false, `build()` leaves out the redirect URIs. It also leaves out `allowedScopesByResource` if no permission uses it. The builder keeps both values, so they are used again when you set the code permission back to true, or reset it to true with null. To remove them from the builder, set them to null.

### Opt-in client metadata configuration and admission

`OAuthClientMetadataPolicy.disabledInstance()` is the default. Enable configuration with
`withAddressResolver(resolver).cache(selectedCache).build()` or
`fromAddressResolverAndCache(resolver, selectedCache)`. Both the resolver and cache backend
must be selected explicitly. Clearing either required builder property with null makes build fail.
Select `InMemoryOAuthClientMetadataCache.fromMaximumEntries(128)` for a bounded, volatile
single-process cache, or supply application-owned shared storage. The required
`OAuthServerAddressResolver` is trusted infrastructure that returns all numeric answers,
honors the shrinking remaining budget and supports concurrent callers. Building invokes no resolver,
provider, signing, HTTP or thread creation. Clearing the builder resolver with null makes build fail;
there is no system resolver, alias setter or implicit transport fallback.

`allowedOrigins(null)` resets to all eligible public HTTPS origins, an empty set denies all, and a
nonempty set is a complete immutable restriction snapshot. Supply origins with scheme, host and
optional port only, without a slash, path, query, fragment or userinfo. Scheme and host comparison is
case insensitive; port is exact, including absent versus explicit 443. Origins cannot relax the
mandatory public destination rule. At most 4096 origins and 128 KiB aggregate text are accepted.

| Policy setter | Default | Inclusive range |
|---|---:|---|
| maximumDocumentBytes |5120 bytes|1024–5120|
| maximumFreshness |300 seconds|0–1 hour|
| maximumConcurrentFetches |8 fetches|1–64|
| maximumResolvedAddresses |16 addresses|1–64|

Null resets each exact default. Invalid supplied values fail immediately. Integer getters are boxed;
optional absence is explicit. These four policy rows and the selected in-memory cache's separate capacity range are part of the issuer limits surface. The integrated transport and selected backend enforce their respective bounds.

The internal parser uses strict UTF-8 and bounded JSON, including duplicate-member and depth checks.
It requires exact `client_id`, nonempty `client_name` and nonempty safe `redirect_uris`. Absent singular and
plural token authentication declarations select `none`. A present `token_endpoint_auth_methods_supported` must be
a nonempty bounded string array; repeated strings are harmless. A present singular `token_endpoint_auth_method`
must belong to that array. The client is public, unless the issuer accepts client assertions and the document
supports `private_key_jwt`; see [the table above](#clients-that-a-metadata-document-describes). Other
well-formed methods next to `none` are ignored. A document that supports neither method, an inconsistent singular value, malformed
types or any `client_secret_basic`, `client_secret_post` or `client_secret_jwt` declaration rejects the
document. Method names are exact and case sensitive. The grant list must contain `authorization_code`, which is
also the default when `grant_types` is omitted. `urn:ietf:params:oauth:grant-type:jwt-bearer` permits the client to use
[identity assertions](enterprise-managed-authorization.md#what-the-client-needs), if you enabled them and the client uses its own key. Other
grant strings are ignored for capabilities; they do not enable device, client-credentials, password, implicit or other grants. JSON
array/member types and duplicate entries remain checked. Refresh permission requires the listed
`refresh_token`, server refresh support and application approval. Only the code response type is
accepted. HTTP IP
loopback redirects to literal `127.0.0.1` or `[::1]` require the explicit
`allowNativeLoopbackRedirects(true)` server opt-in for an omitted, `web` or `native`
`application_type` declaration. Exact localhost redirects require their separate
`allowLocalhostRedirects(true)` opt-in for exact matching, or the separate
`allowLocalhostAnyPortRedirects(true)` option for a port-less `http://localhost` registration. The
new option enables only the port-less profile; fixed-port localhost metadata still requires the
exact option. A document listing IP literals and localhost requires its applicable flags for both
forms. Scheme, host, raw path and query stay exact under either port exception. Code redemption
remains bound to the exact redirect actually admitted. All options default off; false or null disables
the selected option without changing the others. Redirect spellings are preserved, and current ingress capacities still apply.

Installed MCP clients listen on a loopback address and list it in their metadata document. One listed redirect
whose option is off refuses the whole document, so the client cannot connect even through another redirect
that is allowed. These clients need the following options on `OAuthAuthorizationServer.Builder`:

| Client | Loopback redirects in its document | Options to enable |
|---|---|---|
| Claude Code, Codex | `http://127.0.0.1/callback` and `http://localhost/callback` | `allowNativeLoopbackRedirects` and `allowLocalhostAnyPortRedirects` |
| Cursor | `http://127.0.0.1:8787/callback` and `http://localhost:8787/callback` | `allowNativeLoopbackRedirects` and `allowLocalhostRedirects` |
| Visual Studio Code | `http://127.0.0.1:33418/` | `allowNativeLoopbackRedirects` |
| Zed | `http://127.0.0.1/callback` | `allowNativeLoopbackRedirects` |
| Claude.ai and ChatGPT on the web | None; HTTPS only | None |

Cursor and Visual Studio Code also list HTTPS redirects. Those need the same options, because the document
as a whole must be accepted first. The client vendor controls its document and can change it, so check the current
one when a client stops connecting. An observer sees such a refusal as `INVALID_CLIENT`. A redirect that is
not in the document, or differs in its port without the any-port option, is refused as `REDIRECT_NOT_TRUSTED`.

Any program on the user's computer can listen on a loopback port. S256 PKCE keeps a program that only
receives the redirect from redeeming the code, and the consent page should show the exact return address.

Recognized optional fields have checked JSON types. The optional application type must be `web` or `native`; it does not enable a redirect policy. Scope and software statements
confer no application authorization, trusted scopes or authentication authority.
References in metadata and unknown ordinary extensions are never fetched, except the `jwks_uri` of a client that
must use its key. `jwks` and `jwks_uri` are mutually exclusive. Symmetric key material,
client secrets and private JWK members are rejected recursively, including nested extensions. For a public
client, public keys and `token_endpoint_auth_signing_alg` receive structural/type checks only.
Display text must be escaped by the application, and URL possession does not establish benevolent software.

CIMD document validation, pinned HTTPS retrieval, registry-first selection and fresh retrieval before eligible credential transitions are integrated into `OAuthAuthorizationServer`. Parsing or reconstructing a cache carrier is not proof of a current fetch. Metadata advertises CIMD only when the configured policy is enabled; exact registered clients always take precedence. Each eligible code/refresh attempt requires its own successful HTTP 200 and the final grant, permission and store checks described below.

### Client-metadata cache storage

`OAuthClientMetadataPolicy.Builder.cache(...)` accepts application-supplied storage, including
a shared backend. Omitting it or passing null makes an enabled policy fail to build; there is
no implicit backend or local fallback. Building a policy never calls a provider or starts a thread.
Reuse a selected backend explicitly when engines should share storage. An in-memory backend
still shares only within its JVM. Its `fromMaximumEntries(...)` factory accepts 1–4096 entries;
`fromDefaults()` selects 128. Applications bound their custom backend's capacity.

`OAuthClientMetadataCache` reads opaque carriers and performs atomic exact-version replacement
or removal. A missing expected version requires absence. A comparison conflict changes nothing.
Failures are distinct from misses and conflicts and use the fixed-diagnostic
`OAuthClientMetadataCacheException`. Providers honor the shrinking positive operation budget
and interruption; application code remains cooperative. A failed optional-cache write may
have applied, and eviction/expiry removes historical version ordering. This interface provides
no credential consumption, distributed lock, authoritative-store fallback or loader callback.

Keys and entries reconstructed from storage are syntax-bounded data. Core must authenticate their sealed form, namespace/provenance and current policy/time before metadata use. Stored expiry is a cleanup hint, not trusted freshness; the selected in-memory backend does not interpret it. A cache hit never supplies the fresh HTTP 200 required at code exchange or refresh. Cache storage is optional reuse, not an authoritative store, durable ordering or a deployment qualification.

The explicitly selected `InMemoryOAuthClientMetadataCache` serializes access to a private bounded map, evicts before insertion and drains each mutation. Timed interruptible outer locking keeps retained entries within the configured capacity; it exposes no map, listener, loader or worker thread. This is a volatile JVM-local backend, not an implicit default or a distributed cache.


#### Authenticated optional client metadata reuse

The internal metadata coordinator selects the configured cache once, authenticates a distinct cache envelope, and re-admits the stored document under its current policy. Stable keys bind the exact issuer/configuration/client identity, shared freshness policy and fixed anonymous request profile; compatible nodes need the same sealing keys and trustworthy clocks. Cache carrier reconstruction alone grants no metadata or credential authority. Stored UTC fetch and expiry facts, key, version and document bytes are authenticated.

Clock sampling validates its order against the previously published observation. A concurrent publication causes a fresh sample, rather than a rollback classification. No clock, cache or transport callback runs under a sampling lock. The earliest receipt sample remains the freshness anchor when sampling repeats; a newer checked time cannot extend expiry or return an expired snapshot. Once a sample reports rollback, the operation skips further reuse and cache publication, even if time recovers before a fallback fetch. A rollback first noticed after an optional write blocks subsequent reuse while time remains behind; it does not undo an applied cache write. Sampling retries retain the original deadline and interruption checks. This local optional-cache detector does not change authoritative issuer state, coordinate clocks across nodes or detect an unobserved rollback after restart. Encryption cannot prevent replay of a still-fresh authentic cache record.

CIMD reuse selects shared HTTP freshness semantics even for a single-process backend: valid `s-maxage` overrides `max-age` and `Expires`. Named `Vary` fields match because the pinned request fixes every header value or absence; its method/header template and exact target URI are bound into cache identity. `Vary: *` and malformed variation lists cannot match. See [RFC 9111 §4.1](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.1) and [§5.2.2.10](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.10).

Reuse still requires explicit finite freshness. HTTP Age, apparent age from Date and a conservative transport-delay bound are subtracted before applying the local maximum and rounding expiry down to a whole second. Missing/ambiguous freshness, malformed Age/Date/Expires, conflicting age directives, no-store/no-cache and private remain non-reusable. There is no heuristic freshness, stale fallback or conditional revalidation. This CIMD profile does not change JWKS or discovery lifetime rules.

The localhost any-port option is bound into cache configuration when enabled. Disabled, absent and
null retain the earlier namespace byte-for-byte. Enabled/disabled entries cannot be exchanged or
rekeyed across contexts. The envelope format and authoritative records are unchanged; no bulk
migration is required. Stored codes retain their actual authorization redirect. These matching options govern new
authorization requests; they do not refuse a code or refresh token whose redirect the client still lists.

The corrected policy uses a new configuration namespace within the existing cache-key/envelope format. Earlier-policy envelopes are cold misses, including rewrapped carriers; no old lifetime is trusted without a new fetch. Old and new nodes cannot populate one another's namespace. Optional cache entries may age out or be evicted normally; no authoritative store migration, bulk deletion or backend API change is needed. A future change to the fixed request template changes its namespace binding as well.

Optional-cache corruption, absence or failure can lead to a new fetch within the original shrinking deadline. Interrupt or exhausted budget aborts. A valid fetch may skip storage if its envelope does not fit the configured sealer cap; the cap is never raised. Observed-version writes are conditional, with no blind retry after conflict or uncertain write. An authenticated newer fetch timestamp also prevents an older-clock replacement. Eviction removes history, so this is not durable ordering or distributed fencing.

Only HTTP 200 can supply a metadata document. Metadata responses with 401, 403, 404 or 410 reject the client as `INVALID_CLIENT`; the public issuer returns its fixed local 400 `invalid_client` response, without a redirect or an authentication challenge from the metadata server. Other non-200 statuses, including 408, 429 and 5xx, remain `CLIENT_METADATA_UNAVAILABLE`, whose failure response is fixed 503 `server_error`. Redirect refusal and transport, TLS, deadline or interruption failures also remain unavailable. These are local CIMD classifications, not forwarded origin statuses. Remote response bodies, Location, WWW-Authenticate and Retry-After values never enter the issuer error response or cause an authentication retry, redirect, sleep or automatic retry. Error responses are not cached and cannot satisfy a required fresh fetch. A failed fresh fetch never falls back to an existing cache entry. A client's key set differs in one point: every failure to get it is `CLIENT_METADATA_UNAVAILABLE`, also 401, 403, 404 and 410. When the host refuses the client (401, 403, 404 or 410) or sends an invalid document, the entry is removed. When the document is only unavailable, the entry can still serve consent pages until its original expiry.

Fetches run synchronously on caller threads through the pinned HTTPS driver, outside authoritative transactions. A per-coordinator permit bound limits active fetches of documents and key sets together. Callers wait interruptibly for capacity within the original shrinking operation deadline; neither waiting for the authorization sublimit nor waiting for total capacity renews that budget. No background executor or single-flight sharing is introduced. When the configured bound is at least two, authorization requests cannot occupy the last credential-transition slot. Applications must bound incoming concurrent requests and their waiting caller threads. The bypass path owns its new successful 200 and never uses a cached document in its place. If the cached document differs in its client name, redirect URIs, application type, refresh permission, authentication method or keys, the issuer removes it, so that the next consent page shows the current one. A cache fault during this comparison does not fail the request. Registry-first selection and the permission checks before a code or refresh token is used are integrated into the public engine. These internal fetch helpers expose no transferable current-fetch capability.

<a id="pinned-transport-admission-helpers"></a>

### Pinned HTTPS transport contract

The key set of a client with a metadata document goes through the same transport and rules as the document. Only its size
limit and accepted media types differ: 64 KiB, with `application/jwk-set+json` or `application/json`.

The CIMD transport uses copied numeric-address admission and bounded HTTP/1.1 response
parsing. Address admission inspects every supplied answer, applies the configured answer cap before
deduplication, and returns immutable copied numeric values without retaining resolver hostnames or
performing hostname/reverse lookup. Private, local, metadata, special-purpose, scoped and represented
mapped/translated/known NAT64 destinations are rejected. Numeric bytes cannot reveal unknown
network-specific translation, and an already normalized IPv4 answer cannot reveal a lost IPv6 spelling;
applications still supply trusted resolver/network controls.

Response parsing bounds lines, header bytes/fields, informational responses, complete framing bytes
and configured document bytes. It requires strict CRLF and unambiguous content length or chunked
framing. A200 document requires supported JSON media and identity content encoding. Redirects,
including304, reject; other final statuses supply no admitted document body. Informational fields
are discarded. Repeated cache fields are preserved for freshness policy, without merging
away ambiguity. Chunk extensions are validated, and nonempty trailers are rejected. Declared,
chunked and close-delimited documents remain bounded; premature or malformed endings fail.

The address and HTTP helpers remain pure. The pinned driver connects with JDK
SocketChannel/Selector and SSLEngine to a copied numeric answer, verifies the connected peer and
port, and keeps the original hostname for HTTPS certificate checks, SNI and HTTP Host. Each fetch
resolves once and admits every answer before selecting the first; a later fetch resolves again.
There is no proxy, stock HttpClient fallback, redirect, connection retry, cookie or credential.
TLS 1.2/1.3 and HTTP/1.1 are supported. A fresh context per exchange prevents connection/session reuse.
Three fixed 64KiB TLS buffers, a 512KiB aggregate wire bound including cleanup writes, request/header/
document bounds and the shrinking operation/request deadline limit work. Partial writes and reads
remain nonblocking. Raw TCP EOF is an error; only authenticated TLS close_notify supplies clean EOF.
Cleanup closes the socket and selector on every outcome, with a bounded best-effort TLS close alert.

The private context uses local trust material and explicit revocation-disabled PKIX parameters.
It keeps the first supplied certificate as the leaf and constructs paths from the remaining supplied
certificates and configured local trust anchors. Shuffled intermediates, cross-signed roots and
alternate issuer certificates can be used without retrieving missing certificates. The entire input
is bounded to ten certificates of at most 32KiB each; at most 128 candidate prefixes are checked,
and exhausting that allowance fails closed. Each path must pass local PKIX validation before a
complete anchored chain reaches the JDK extended trust manager for normal TLS algorithm,
end-entity and hostname checks. A rejected alternative may be backtracked within the same bound. This
specialized path requires the inspected java.base SunJSSE/SUN providers and the standard extended
trust-manager implementation; unsupported providers fail closed. No application TLS-context bypass
or process-global security-property change is exposed. JDK implementation changes require continued
qualification. Provider, resolver and local trust-store work are trusted cooperative callbacks;
Revetsec cannot forcibly preempt blocking work inside them. Revocation is intentionally disabled
for this anonymous metadata fetch so certificate-related AIA/OCSP/CRL network retrieval cannot
escape the selected numeric destination. Applications control their trusted runtime/network setup.

The application cache-storage interface, explicitly selected bounded in-memory implementation and builder injection are implemented. Revetsec owns document validation and freshness for every backend. Code redemption and refresh require a new successful 200 for that operation before consuming state; shared cached data cannot satisfy the fresh-fetch requirement. CIMD remains opt-in, and registered clients take precedence without metadata fallback.

<a id="internal-registry-and-credential-binding"></a>

### Client binding before credential transitions

Exact registered clients take precedence, including URL-shaped IDs. A registry fault, null result or mismatched identity is an infrastructure failure and never permits metadata fallback. Client secrets and introspection remain registry-only. Unknown URL clients use CIMD only when the engine selects an enabled metadata fetcher.

CIMD's scope/software declarations confer no authority, and its keys only prove who sent a request. Configured server resources/scopes form the request ceiling; explicit application approval is still necessary.

A stored interaction, code or grant belongs to the client that started it: the same client ID, from the same source (registration or metadata document), with the same `configurationVersion`, and with authentication that is not weaker than before. From weakest to strongest, the methods are none, a client secret and a signed client assertion. It makes no difference whether a secret comes in the Basic header or in the form body. The keys themselves are not part of the client. A public client therefore never continues a grant of a confidential one. A client that becomes confidential continues its public grants. After its next exchange or refresh, such a grant counts as confidential and is refused if the client becomes public again. Switching between registration and metadata requires new authorization.

Each step then asks whether the current registration or document still permits what the user approved: the authorization-code or refresh permission, the redirect URI that was used, the resource and every approved scope. Additions and other changes make no difference, so a client can add a redirect URI between the consent page and the code exchange. A permission that is no longer there refuses the request, uses no credential and leaves the grant as it is. [Registration edits](#registration-edits) lists the effects.

Every eligible code/refresh attempt, including a retry after a store conflict and a bound used-credential replay against an active grant, performs its own successful 200 via the pinned transport before final authoritative state reads/consumption or replay invalidation. A prior snapshot, another operation's 200 or the shared cache cannot replace this fetch; the cache is read only to remove a document that the fetch contradicts. Registry, fetch, store, policy and signing share the original shrinking deadline. Failure, invalid metadata or a withdrawn permission releases no credentials and leaves an unused code/current refresh unconsumed; valid fully bound reuse retains strict whole-grant invalidation. No callback/network/signing runs inside a backend commit.

Before a credential transition can spend CIMD fetch capacity, local reads must identify a retained credential and its grant with matching owner, resource and current issuer/subject fences. Code requests also match PKCE and any supplied redirect. An unused code must remain pending and unexpired; an unused refresh must remain current and unexpired. A bound used credential remains eligible while fresh authentication could still authorize replay-triggered revocation of its active grant; once that grant is revoked, it cannot drive repeated fetches. A refresh pre-read can straddle a concurrent rotation: head contradictions require an unchanged-read-set barrier before they are reported as corruption; a changed observation retries within the same attempt/deadline bound. These pre-reads admit only external work. The permission checks against the fresh document and complete final store reads remain mandatory, including after conflicts and concurrent expiry or revocation.

Revocation by a public client never fetches its metadata document and does not read the metadata cache. The document says what a client may ask for, not who sent the request, and such a client must be able to sign out while its website is down or after it changed the document. A client that signs its request is different: its document says which key is current, so the issuer reads it, and the keys if needed, once the request shows a live token of that client. [Revoke grants](#revoke-grants-and-introspect-resource-tokens) describes who can revoke what.

## Authorize a browser

The application owns login, session fixation defenses, browser binding, consent UI and CSRF checks. Keep the issuer continuation handle in protected server-side session state; never take a submitted subject or scope list as proof of authentication or approval. Establish a never-used subject through the trusted account lifecycle before approving a grant for it; do not auto-create missing subject fences while processing authorization traffic.

Register the exact configured routes and preserve materialized body, raw query and header occurrences. Call `beginAuthorizationResult` for GET authorization, render its restricted interaction after app authentication, and submit the trusted decision through `completeAuthorizationResult` with app session and CSRF protection. `resumeAuthorizationResult` rechecks a continuation before rendering. An interaction does not authenticate a user. Initial approval rechecks grant policy before committing, keeps the app subject and only narrows scopes/refresh. Each conflict resolves current client facts and runs policy again; denial consumes the interaction without a credential.

Use one app-generated [`BrowserBinding`](https://javadoc.revetsec.com/com/revetsec/BrowserBinding.html), whose fresh form is an independent canonical 32-byte random value, independent of OAuth state. Keep it in protected server session state; never construct it from a submitted cookie merely to satisfy the type. Resume the issuer interaction before rendering a later consent view, escape untrusted client display text, and complete with a server-derived decision. Issuer operations retain their exact canonical-43 boundary. Emit a credential-bearing response only from the returned admitted completion variant. Unknown or confirmed-but-not-admitted mutations require reconciliation, even if a local session still holds an interaction handle.

### Supply an application decision

```java
OAuthAuthorizationDecision decision = OAuthAuthorizationDecision
    .withSubject("issuer-local-user-id")
    .authorizedScopesByResource(Map.of("https://api.example/mcp", Set.of("read")))
    .build();
```

The app authenticates the subject on the server and protects the session and consent submission. The issuer checks that the decision retains the subject and is a subset of the interaction, current client and server configuration. `deniedInstance()` expresses denial with no subject or resource map. An explicit one-resource empty scope set is representable for a policy denial; it never authorizes a zero-scope credential. Refresh defaults false and also requires server/client approval.

`OAuthGrantPolicy` rechecks permissions at approval, code exchange and refresh. Its `OAuthGrantContext` has no public constructor, factory or builder. The issuer supplies checked facts; the application may return denial or a decision that keeps the subject and narrows authority. `getGrantValue()` explicitly releases a sensitive grant-management handle to trusted application code; never log it.

<a id="internal-ingress-implementation"></a>

### Preserve and bound HTTP inputs

The internal ingress helpers serve the public `OAuthAuthorizationServer` entry points. The consent ledger prepares interactions and unused codes; code redemption and refresh rotation issue credentials only after the authoritative store commits.

Raw query/form parsing retains duplicate occurrences until validation. Recognized security parameters cannot repeat, even with identical values or percent-encoded names. Unknown ordinary extensions are ignored after strict decoding and consume the same field and input limits. Malformed escapes, malformed UTF-8 and unpaired surrogates reject the whole input. Bounds apply before copying/decoding; the fixed structure caps are 128 query/form fields across both channels and 64 header occurrences. Header sizes include serialized names, separators and CRLF bytes. The trusted HTTP edge must preserve every occurrence and enforce allocation, framing, routing and TLS before calling the engine.

For authorization requests, nonempty `state` is restricted to ASCII U+0020–U+007E before client lookup or store access; its exact decoded value is preserved, with no normalization. Existing absent/empty handling is unchanged. An individually valid set of fields can still exceed the configured sealed-record capacity. New interactions are refused with a fixed local `400 invalid_request` before mutation when their pending or completed representation, or the grant that approval leads to, cannot fit, including full nanosecond floor precision. This first check assumes the shortest possible user ID, because the user is not known yet; it refuses what cannot fit for anyone. This admission bound performs no sealing and does not reclassify authenticated stored-row decode failures. Previously stored Unicode state remains readable; no record format, address or migration changes are introduced.

`completeAuthorizationResult` checks the grant again, now with the real user ID and the scopes that were approved. A grant holds the user ID, client ID, redirect URI, resource and scopes, and it is stored again when its code is used and when it is revoked. If it could exceed `maximumStoreRecordBytes` at any of these steps, the approval is rejected with the reason `MALFORMED_REQUEST` and the fixed `400 invalid_request`, and nothing is stored. The size of a grant therefore never leaves a client with a code that it cannot use, or you with a grant that you cannot revoke. The interaction stays pending, so the user can still approve fewer scopes. If ordinary requests reach this limit, raise `maximumStoreRecordBytes` and the maximum sealed length of the state sealer, or use shorter user IDs, redirect URIs or scope names.

Allow enough space in `maximumRequestBodyBytes` for the signed access token. Before committing issuance, the
issuer checks the token and the enabled endpoint forms. Introspection includes the encoded resource. Revocation
includes the client's authentication fields at the size used for issuance. Basic authentication uses the header.
If these do not fit, issuance fails with `CONFIGURATION_INVALID` without consuming the assertion, code or refresh
token. Allow extra room for optional fields, longer future credentials and longer signing key identifiers.

Authorization admission accepts GET with an empty body. Form endpoints accept POST with one `application/x-www-form-urlencoded` Content-Type and UTF-8 or absent charset; content encoding and query security parameters are rejected. Authorization and Content-Type duplicates include differently cased header names. Basic credentials use percent-decoded exact client IDs and UTF-8 secret bytes. A body `client_id` sent with Basic must exactly equal the decoded Basic client ID; a different or empty value is a malformed request, refused before the client repository or secret verifier is called. A malformed Basic header is still a client rejection, whatever the body says. A `client_secret` in the form body is decoded the same way and follows the same rules; it must occur once, with a value. A `client_assertion` must occur once, together with `client_assertion_type`, and only at the token and revocation endpoints. A wrong assertion or secret never counts as a public client. A false verifier result is a client rejection; a null result, nonfatal callback failure, interruption or exhausted cooperative deadline is an infrastructure fault. Temporary decoded arrays are cleared on every exit, including a fatal VM error; decoded secrets are never materialized as immutable Strings.

Registered redirect matching preserves every component's spelling. HTTPS redirects match exactly. Explicit native IP-loopback policy can vary only the port of literal `127.0.0.1` or `[::1]`; the exact localhost policy matches its configured port. The separate `allowLocalhostAnyPortRedirects(true)`
option permits port variation only for registered port-less `http://localhost` redirects. Its scheme, host,
raw path and query stay exact, including percent-encoding spelling. A supplied port must be valid;
an omitted request port is also representable. Fixed-port localhost registrations require the exact
localhost option and remain fixed. These policies default off in the server builder. Resources compare as exact identifiers, apart from the [two spellings of a resource without a path](#values-bounds-and-diagnostics), and are never fetched. An omitted or empty `scope` selects the client/server intersection on authorization and every approved scope on refresh; explicit scope must fit that set, and empty authority is rejected. A code exchange ignores `scope`, because the approval already decided it. A repeated `scope` is refused on every endpoint. S256 challenges require canonical 43-character Base64url; code verifiers require 43–128 ASCII unreserved characters. These checks admit requests, not grants: policy decisions, replay protection, grant/resource binding and credential publication remain engine responsibilities.

The observer's `didEnableLocalhostAnyPortRedirects()` hook runs once after successful construction
when that option is enabled. The separate `didUseLocalhostAnyPortRedirects()` hook runs once per
authorization operation that needs its matching relaxation, before store work, including a later
admission rejection. An exact match already admitted by the exact-localhost option does not emit
use. Hooks carry no request data and use the usual caller-thread failure containment; interruption
remains visible and fatal VM errors propagate. They do not replace the endpoint event pair.

The server builder applies the approved ingress ranges together with the remaining issuer limits. The limits registry remains internal.

<a id="internal-consent-ledger-and-pending-grants"></a>

### Consent, one-use codes and grant binding

The internal ledger creates independent random 32-byte interaction handles and codes. Storage addresses hash
those credentials; the application supplies a separate canonical 32-byte random browser binding. Its digest
is compared in constant time. Neither OAuth state nor an application subject substitutes for this binding.
An immutable consent record binds the exact selected redirect, resource, S256 challenge, requested scopes,
optional state, current issuer incarnation/epoch and a digest of the client's identity: its source, client ID,
configurationVersion and authentication method. Resolution of the current client, application login/session
fixation/CSRF protection and policy callbacks remain responsibilities of the engine and application edge.

Resume uses an authoritative condition-only barrier. Completion re-reads consent and current
fences, checks the browser, the client and its current permissions, and the application resource/scope subset
against the reviewed request and current server authority. An allowed nonempty decision requires an established subject fence.
It atomically completes the interaction and inserts an unused code and pending grant with their authority-derived floors. The internal code return requires a known COMMITTED receipt and final release admission. A denial, including an explicit empty
scope decision, completes consent without creating a code or grant. Duplicate or racing completion cannot
re-emit a code. UNKNOWN yields no handle, review or code and is never automatically retried.

Code and grant records bind issuer and subject incarnation **and** epoch. They use exact bounded schemas;
authentication of the common envelope alone cannot authorize a transition. Pending grant retention currently
ends at unused code expiry. The internal first-redemption transition atomically pins the maximum access lifetime and extend
code/grant retention to H, alongside issued-jti and optional refresh facts. The checked calculator includes
family absolute expiry (or first no-refresh token expiry), the pinned maximum access lifetime, skew, total
deadline and public metadata HTTP cache max-age. Physical retention rounds up to whole seconds; credential validity
rounds down. Overflow is rejected, and a pinned lifetime is never increased. The calculator alone confers no issuance authority. The internal redemption transition below consumes
pending grants; the integrated refresh, key lifecycle and online-status paths enforce the descendant contracts below.

Operation expiry is checked before and after a cooperative backend callback. A callback returning after code
or consent expiry cannot publish success, even when the backend committed. Tests use deterministic
interleavings over the existing single-process atomic fixture. They do not prove a durable backend, process
recovery, failover or actual parallel execution.

## Issue and refresh tokens

`tokenResult` handles code exchange, strict refresh rotation, [tokens for machine clients](#issue-tokens-to-machine-clients) and, if you configure it, the exchange of an [identity assertion](enterprise-managed-authorization.md). `revokeResult` invalidates the whole grant of a user's credential, or a single token of a machine client, for a registered client or a metadata URL. `introspectionResult` accepts registered confidential resource-only callers; an optional resource selector must belong to the server registry and caller allowlist. Without one, or with an empty one, the request means the only resource of the issuer that the caller's `introspectionResources` names. A caller that may check several gets `invalid_target`. Metadata/JWKS advertise the configured profile, including CIMD only when enabled. Request Host/Forwarded values provide no authority.

A `client_assertion` needs its `client_assertion_type`. An incomplete or empty pair, malformed encoding, use at the
introspection or authorization endpoint or use together with a client secret is an `invalid_request`. A complete pair is
checked as [described above](#authenticate-clients-with-their-own-key); an issuer without selected algorithms refuses it as
`invalid_client`. A request with a client secret always concerns a registered client and
cannot fall back to CIMD.

The token endpoint checks `grant_type` first. A grant that the issuer does not offer is `unsupported_grant_type`,
whatever else is wrong with the request. A missing field of the grant, or the credential of another grant, is
`invalid_request`. Only then is the client authenticated. Only an exchange of an identity assertion has an
`error_description` in its rejections, always one of a few fixed texts; they help the administrator who sets up the connection.

Register the exact configured routes before passing the original materialized method, query, body and all header occurrences to the issuer. Transport helpers do not supply application login, authorization or session recovery. The host still owns body/query/header acquisition limits, request framing, TLS and route selection.

| Route/work | Public operation | Host action |
| --- | --- | --- |
| Browser authorization GET | `beginAuthorizationResult`, then `resumeAuthorizationResult` / `completeAuthorizationResult` | Protect login/consent and the independent browser binding; do not expose a continuation as identity. |
| Token POST | `tokenResult` | Emit only the returned success/rejection response; do not replay credential work after uncertain or withheld commitment. |
| Optional revocation POST | `revokeResult` | Preserve uniform unknown-token response semantics and distinguish infrastructure failure. |
| Optional introspection POST | `introspectionResult` | Use registered confidential resource authorization and the configured resource selector. |
| Public metadata/JWKS GET or HEAD | `metadataResponse` / `jwksResponse` | Publish the configured issuer profile, preserve HEAD representation headers, and implement conditional HTTP handling if needed. |
| Resource access by users | `validateAccessTokenResult` | Authorize only from the successful checked token and issuer-local grant handle; raw parsing or a signature alone is insufficient. |
| Shared resource access | `validateCallerResult` | Authorize the specific user or client variant. Reject other outcomes. |
| Resource access by machine clients | `validateClientAccessTokenResult` | Identify the caller and its tenant only by the checked client ID, and check the scopes. |

Normal credential/proof output needs a known authoritative commitment or barrier **and final release admission**, including the current root/recovery, time, health and original budget checks. This is distinct from raw initialization/reseal receipts, which acknowledge factual effects and do not open serving admission.

<a id="internal-code-exchange-and-first-issuance"></a>

### Exchange a one-use code

The internal code-exchange transition reauthenticates the current registered client on each bounded attempt.
It reloads the authenticated code and owning grant, binds their exact cross-links and issuer/subject
incarnation plus epoch, and checks S256, resource, client and selected redirect when supplied. The client must
still permit the redirect URI, resource and scopes that the user approved. Wrong client, verifier, resource,
redirect or random code causes no mutation. An expired
unused code cannot issue. Continuing application policy runs outside storage transactions with the original
remaining budget. It can narrow scopes and refresh permission. Null, callback exceptions and exhausted budgets
are unavailable service failures; a returned decision that changes identity or widens authority is an application
configuration failure. Neither consumes the code. Denial or removed server authority atomically terminates pending state.

Before consumption, the transition prepares an RS256 at+jwt with fixed issuer, subject, single audience,
client_id, iat, exp, random jti and sorted scope. It retains the exact bounded JSON response and serialized
no-store headers. Signing, record preparation or response size failure occurs before commit. No caller claim
map is accepted. The public engine applies publication and rotation checks to application-owned key snapshots; the internal encoder alone does not establish durable key lifecycle authority.

One complete transaction consumes code, activates the grant with its maximum access lifetime and H,
inserts the issued-jti record and optional initial refresh record with entity floors while preserving the issuer minimum. Optional refresh
requires server, client, original approval and continuing policy permission. Used code and grant retain together
through at least H and the original code expiry; access rows retain through their own expiry plus margins.
Only a known committed receipt followed by final release admission returns the prepared bytes. CONFLICT discards them and reloads under the original deadline;
UNKNOWN releases nothing and never triggers hidden retransmission. Cooperative expiry/deadline checks
also discard late output when writes may already have occurred.

A fully bound consumed-code replay remains recognizable after ordinary code expiry until retained state
expires. Its transaction revokes the entire grant, including its initial refresh token and access descendants.
A racing redemption loser follows that same path; it cannot release its discarded response. Subsequent
required online status checks the current grant and complete read-set barrier. The public engine composes this status boundary with JWT access-token validation, uses the typed code/refresh wire credentials and prepares complete Location/header bytes before consent commit.

<a id="internal-strict-refresh-rotation"></a>

### Rotate refresh credentials

Each attempt freshly authenticates the client and checks the grant's owner and resource before any replay
invalidation. An unused refresh token also needs a client that still permits refresh tokens, the approved resource
and scopes, and the redirect URI of the original sign-in; otherwise the request is refused and the grant stays.
Issuer and subject incarnations and epochs must
still match. An unused active refresh must also precede its idle and family absolute expiry. The continuing
policy receives the original grant scopes under the remaining operation budget, outside the transaction.
Denial, revoked refresh permission or reduction of that original authority terminates the grant. A returned
decision that changes identity or widens authority is an application configuration failure; null, callback
exceptions and exhausted budgets are unavailable service failures. Those failures do not consume the refresh.

A request may downscope its access token while the replacement refresh retains the original grant scopes.
Future refresh can request those original scopes again. Rotation preserves the original absolute expiry,
maximum access lifetime and fixed retention horizon H. A later configuration never enlarges them; it can only
shorten the new access token, as [Retention and lifetime settings](#retention-and-lifetime-settings) describes.
The final access token may outlive family expiry, and required online status checks its own expiry plus skew.

Before commit, the helper prepares independent random replacement refresh and access-jti identifiers,
signed fixed RS256 at+jwt, sealed records and bounded immutable response bytes. One complete CAS marks
the old refresh USED, replaces the grant head and creates new refresh and issuance rows with authority-derived floors. Known commitment plus final release admission releases those bytes. CONFLICT discards output and reloads under the
same deadline; UNKNOWN releases nothing and permits no guessed rollback or automatic credential retry.

Fully bound used-refresh replay remains recognizable through H, including after its original idle or family
expiry. It atomically revokes the whole grant and every access/refresh descendant. A racing rotation loser
reloads USED and revokes the winner. The result and the observer report `REFRESH_REUSE`; see
[Rejected token requests](#rejected-token-requests). Used rows, code and grant retain through H; access rows
retain through their own expiry plus the configured margins.

`refreshTokenGracePeriod(...)` makes one exception, for a client whose response was lost or that refreshed twice at
once. It is 30 seconds by default, at most 60, and zero turns it off. A used row names the token that replaced it and the whole second of
store time at which that happened. Within the period after that second, the token that the current one replaced is a
retry: it passes every check of a normal refresh (client authentication, resource, scopes, expiry and the grant
policy), and one atomic commit retires the current token and creates a new refresh token and access token. The
issuer never sends a previous response again. Every other used token, and this one after the period, is a replay as
above. A commit must be known to fall inside the period, so a retry in its last moment can fail as unavailable; the
next attempt is then a replay. A thief who copied the replaced token can use it within the period without ending the
grant, and the legitimate client's next refresh then retires the thief's token in turn, so choose the shortest
period that covers your clients' retries.

### Issue tokens to machine clients

With the `client_credentials` grant a registered client gets an access token for itself. There is no user, no consent, no
grant policy and no refresh token. The [SCIM guide](scim-client-credentials.md) shows a complete setup, including secret
rotation.

To offer it, name the resources and scopes in `clientCredentialsResources(...)` and set `clientCredentialsPermitted(true)`
in the registration of each client. The registration is the whole permission:

- The client must authenticate, with its secret in the Basic header or the form body, or with [its own key](#authenticate-clients-with-their-own-key).
- It gets the one resource of its registration. It can leave out `resource`; another resource is `invalid_target`.
- It gets the scopes that the registration and `clientCredentialsResources` both allow. It can ask for fewer with `scope`.
  Any other scope is `invalid_scope`. Without `scope`, or with an empty one, it gets all of them.

The token lasts `clientAccessTokenLifetime`: 90 minutes by default, 5 minutes to 6 hours. Its `sub` and `client_id` are
both the client ID.

### Share a resource between users and machines

Use this when the audience truly is the same, for example a single MCP endpoint. Set the same identifier
in both maps and explicitly declare the overlap. Aliases differing by scheme or host case, an empty path
versus a slash, or a default port cannot be used to declare or bypass sharing.

```java
builder.resources(Map.of(api, Set.of("read")))
    .clientCredentialsResources(Map.of(api, Set.of("provision")))
    .sharedResources(Set.of(api));

var caller = issuer.validateCallerResult(token, api);
if (caller instanceof OAuthIssuerCallerResult.User user) {
  app.requireUser(user.getAccessToken(), "read");
} else if (caller instanceof OAuthIssuerCallerResult.Client client) {
  app.requireMachine(client.getClientId(), client.getScopes(), "provision");
} else {
  app.deny();
}
```

Keep client registrations single-purpose. A machine has equal `sub` and `client_id`. On a shared resource,
a user must have a different subject from the client used to sign in. The restriction concerns only that
pair. A new conflicting approval or identity mapping is an application configuration error. Redemption or
refresh of a previously valid conflicting grant terminates it with `invalid_grant`. The strict validators
continue to accept only their own kind. The combined check chooses one path from signature-checked claims,
then verifies the corresponding stored authority. It never tries a second path. Partition sessions, permissions
and rate limits by issuer, resource, caller kind and identity. Authorize operations from the granted scopes.

**Before enabling sharing**, check every issuer for possible historical subject collisions. On 1.2.0
deny affected pairs in both the grant policy and identity assertion authorizer. If that cannot cover all
issuance paths, pause affected issuance or choose a new audience. Drain in-flight decisions and wait for
ambiguous tokens (up to 15 minutes plus the largest reader clock allowance) and cached decisions to expire.
Skip that wait when collisions were impossible. Upgrade all issuers with sharing off. Update every reader,
including offline JWT and introspection consumers, before enabling the overlap together. To roll back,
stop issuing the departing kind, keep the subject restriction and reject the departing kind until the
last token (up to six hours for machines), clock allowance and cached decisions have expired.

Do not move a resource identifier from one map to the other while tokens for it exist. The issuer refuses the old tokens,
but a service that verifies the JWT itself sees the same audience and takes one kind for the other. Wait until the last
token of the first kind has expired, including the clock skew, or use a new identifier.

**The registration counts at every use.** Unlike the tokens of users, a machine's token is compared with its current
registration each time that `validateClientAccessTokenResult` or introspection checks it. It is refused when:

- the repository returns no registration for the client ID;
- the registration has another `configurationVersion`, or no longer has `clientCredentialsPermitted`;
- the registration or `clientCredentialsResources` no longer allows the resource or one of the token's scopes;
- the client revoked the token, or you called `revokeAllGrants()`. `revokeSubject` and `revokeGrant` concern users only.

Only the last point is permanent. After one of the others, tokens that have not expired work again if you restore the
registration, the resource or the scope. So when you permit a client again, give it a `configurationVersion` that you never
used before.

A new or deleted client secret or key does not end issued tokens. If a secret or private key leaks, also change `configurationVersion`. If your
repository caches registrations, every cut-off is delayed by the age of the cache. A fault of the repository or the store is
an exception and not a refusal; answer it with 503.

A request that was checked just before a change may still finish. The next one is refused. `revokeAllGrants()` also counts for
a token request that is under way: the issuer authenticates the client again before it issues the token.

## Operate the issuer

This section describes the tokens of users. [Issue tokens to machine clients](#issue-tokens-to-machine-clients) says what is different for machines.

`validateAccessTokenResult` uses the JWT access-token validator with a fresh static local public-key snapshot and the original operation Deadline, followed by the uncached exact-profile issuance/grant/subject/issuer check and atomic complete read-set barrier. Only committed admission followed by the final release check constructs `OAuthIssuerAccessTokenResult.Succeeded`, which releases both `VerifiedAccessToken` and the exact checked issuer-local grant handle through explicit getters. A failed/conflicting attempt cannot release its candidate handle. The handle is sensitive management information: scope application lookup keys to issuer/deployment plus handle, never log it, and do not treat a bare string as authority. Generic JWT validation intentionally has no grant handle because it cannot establish current local grant state. No raw BearerToken accessor or proof factory was added to the public API. All callbacks use the shrinking caller budget; trusted synchronous callbacks must honor it.

<a id="internal-online-token-status-admission"></a>

### Validate online access-token status

The internal validator checks a bounded RS256 at+jwt against an explicit local public-key snapshot, exact
issuer and single resource audience and required fixed claims before accessing storage. Token-time admission and restricted access-token proof creation use the healthy authority observed by the actual session; signature/profile recognition creates no proof or temporal-history writes. It then binds the issued-jti record to the exact subject, client, resource, canonical scopes, issuance time and
expiry. The active grant must share the same issuer/subject incarnations and epochs, contain the issued
scopes and cover the access token's pinned lifetime and retention horizon. Grant family expiry does not
prematurely invalidate an access token issued near that expiry. Token expiry plus configured skew is the
admission boundary, but never later than the retention stored with the token. It is checked around the backend
commit.

A successful admission requires one COMMITTED condition-only transaction containing every observed
issuer fence, issued-jti, grant and subject-fence version. Missing issuance/grant returns an inactive verdict
only after an authoritative absence barrier. Missing permanent fences, contradictory authenticated records,
backend faults and unknown barrier acknowledgements remain infrastructure failures. A read barrier creates no uncertain mutation. CONFLICT reloads the entire read set
under the original bounded deadline. No positive token-status cache is used.

Applications that attach organization, tenant or membership selection to a grant keep that mapping in their
own store. During trusted consent completion, a narrow lexical application context can let the continuing
grant-policy callback perform an idempotent `putIfAbsent` for the candidate handle after checking the subject,
client and resource. The same callback can repeat before issuer commit and can see abandoned candidate handles;
such preparation rows are not proof that a grant exists. Code exchange and refresh also report
`authorization_code`/`refresh_token` grant checks but have no consent context, so they may validate only an
existing mapping and must never create or reassign one merely from the grant type. Resource admission first
requires the successful issuer result for the exact handle, then checks the issuer-scoped application row,
current association generation, live membership and required scope. This is not a distributed atomic commit;
cleanup must remain conservative while a grant may still be active. The self-issued example contains a
deterministic synthetic repository test for these lookup and non-rebinding rules.

The barrier is the admission point: revocation racing before it prevents admission after reload; work
admitted before revocation may finish, while subsequent validation rejects. The helper releases only immutable
checked claims internally and retains no received credential. The public engine releases a restricted `VerifiedAccessToken` only after this admission; key publication and retirement follow the [application lifecycle declarations](#issuer-signing-keys-and-public-metadata).
The tests use deterministic single-process store interleavings; durable multi-node, crash and failover
contracts require separate evidence.

<a id="internal-grant-revocation-and-resource-introspection"></a>

### Revoke grants and introspect resource tokens

Client authentication precedes credential lookup, and is repeated before every conflict retry:

- If your client repository has a registration for the client ID, that registration decides. A confidential client
  needs its current secret, or an assertion that one of its current keys signed.
- If it has none, the request proves nothing and metadata documents are enabled, any well-formed
  metadata URL counts as a public client ID. This includes a URL outside `allowedOrigins`. If the client last used the grant with
  its key, the URL alone is refused with `invalid_client`.
- If it has none and the request has a client assertion, the keys of the metadata document decide. The issuer fetches the
  document only for a token that this client can revoke. For every other token the answer is the same empty 200.
- Every other client is refused with `invalid_client`. If you turn metadata documents off, the clients that use them
  can no longer revoke; end their grants with `revokeGrant`, `revokeSubject` or `revokeAllGrants`.

The stored grant then decides. A refresh token, or an access token that the issuer still recognizes, revokes its whole
owning grant, including all access and refresh descendants. The issuer no longer recognizes an access token after its
stored record expires or its signing key leaves the published key set, and answers with the same empty 200. The client ID, resource, persisted issuance and current issuer/subject fences must match
before mutation. Nothing else about the client matters, because revocation only takes access away: a client can still
revoke its grants after it lost a permission, edited its metadata document, got a new `configurationVersion` or moved
between a registration and a metadata document. The exception is a grant that a client last used with the key of its metadata document.
Only an authenticated request can revoke it. The client can no longer do that after it drops its key or deletes the document, after you register it
as a public client, or after you turn `clientAssertionAlgorithms` off, and it has to wait while its website is down. End such grants with `revokeGrant` or
`revokeSubject`. An optional revocation resource selector must match the grant, and an empty one
counts as absent; token hints never select authority. The token of a machine client belongs to no grant, so its revocation ends only that token. This
works for the same client ID also after the registration lost the permission or the issuer no longer offers the
resource. Unknown, malformed, wrong-owner and already-revoked credentials receive identical
empty 200 response bytes after applicable authentication. Authoritative absence and unchanged state
require a complete condition-only barrier. Known grant invalidation uses one exact timed CAS without changing the issuer minimum.
Backend faults, corruption, exhausted budgets and uncertain requested mutations cannot produce success; pure barrier uncertainty is unavailable unless an earlier requested commitment requires reconciliation.

Anyone else who holds a token of a public client, such as a thief or a resource server, can also revoke it, because the
client ID is not a secret. This ends the grant and the user has to sign in again; it gives no access to anything. For a
confidential client they also need the secret or key, as long as the registration stays confidential. After you make the client
public, or delete a registration whose client ID is a metadata URL, the token alone is enough to end a grant that the
client received with its secret. Refresh is already refused for such a grant.

Retained expired access credentials can revoke a still-live refresh grant. This uses an internal signature
recognition profile without time admission, then exact persisted issuance and ownership checks. It never
admits a token to a resource or introspection: those paths still enforce ordinary expiry and skew. Expired
refresh rows remain usable for revocation while retained through H, without authorizing token issuance.
The trusted app grant-reference operation is monotonic and can safely be repeated after reconciliation;
it also terminates a pending grant. Subject and issuer epoch operations retain their separate non-idempotent
UNKNOWN reconciliation rules.

Introspection authenticates a registered confidential resource-only client with an exact resource allowlist.
The selected resource is trusted endpoint configuration; Host and token claims cannot select its authority. A request
without `resource` is checked for the only configured resource of that allowlist.
On a shared resource the issuer chooses the same single path as caller validation. Machine tokens require
the same current registration and status checks as `validateClientAccessTokenResult`. User tokens release checked claims, active:true and token_type:Bearer after the full four-row
COMMITTED admission barrier and final release admission. Exact bounded body/header bytes are prepared before that barrier. Unknown,
expired, revoked, wrong-resource or refresh credentials return only {"active":false}. Storage failure remains
a service failure, never inactive. Every operation checks current status with no positive cache. Responses
are immutable copied bytes with no-store/no-cache headers and redacted diagnostics.

<a id="prepared-response-and-credential-wire-contracts"></a>

### Emit prepared HTTP responses

`OAuthServerResponse` is immutable and restricted to server preparation. Its public methods are
`getStatusCode()`, `getHeaders()`, `getLocationWithCredentials()` and `toHttpBodyWithCredentials()`.
The header map and its lists are immutable and exclude `Location`. The explicit Location accessor
and defensive body copy are privileged HTTP emission: token/introspection bodies may contain
credentials or personal data. Identity equality and a fixed redacted `toString()` prevent accidental
credential comparison or diagnostic serialization. There is no public factory or builder.

Internal token, status and public metadata helpers retain this response. Private responses include
`Cache-Control: no-store`, `Pragma: no-cache` and `Referrer-Policy: no-referrer`. Public metadata
has its existing finite freshness/revalidation policy; HEAD retains the representation length while
emitting no body. Response-body limits are separate from the aggregate serialized header limit,
which includes the status line, Location, all field names/values and every CRLF.

The response-producing consent path authenticates the saved interaction and checks its browser
and the client's current permissions before preparing a 303. Approval emits a typed code; denial or an
explicit empty scope decision emits only `access_denied`. The original query spelling is retained,
with one strict UTF-8/form encoding of state and issuer. Absent and empty state remain distinct.
Original non-ASCII URI characters receive URI ASCII encoding for the HTTP Location field; existing
ASCII query percent spelling is preserved. Response overflow occurs before atomic completion and
leaves consent pending. A known COMMITTED receipt and final release admission are required before returning the prepared response;
a conflict prepares again and an unknown outcome releases no response. Subsequent emission never
recomputes code, timestamps or contents.

Authorization codes use `rsc1_` and refresh tokens use `rsr1_`, followed by 43 canonical unpadded
base64url characters encoding 32 random bytes. Their complete typed wire spelling is hashed into
ledger identifiers. Wrong kinds, bare nonce handles, padding and noncanonical trailing bits reject
before authoritative code/refresh reads. Revocation retains its authenticated uniform-success
handling for unknown/malformed/wrong-kind credentials; hints do not override grammar. These are
internal issuance contracts, with no public credential-construction API or additional store schema.

Every numeric setting of the issuer builder has a default and inclusive bounds; the CIMD policy and selected cache add their own. See the [builder source contracts](../src/main/java/com/revetsec/oauth/server/OAuthAuthorizationServer.java) for defaults, inclusive intervals and null resets. Build checks request timeout within total deadline, code lifetime within interaction lifetime, refresh-enabled access/idle/absolute ordering, skew within half the access lifetime, copied resource/scope limits and sealed-record capacity within the configured sealer cap. Retention arithmetic keeps fractional-duration precision. Construction does not initialize storage or qualify a deployment.

### Restricted outcomes and failure boundary

The public issuer result types are sealed and cannot be constructed by applications. Authorization yields a restricted interaction, completed response, denial response or fixed rejection; token, revocation and introspection yield success or fixed rejection. A restricted interaction exposes its secret continuation handle, checked client ID, optional untrusted display name, exact selected redirect, requested resource/scopes and expiry. Escape display text and keep the handle in the protected app session. It is not user authentication, and a previous UI view is never completion authority.

Issuer access-token success releases the existing `VerifiedAccessToken` only after the public engine composes JWT access-token validation and an authoritative uncached issuer status barrier. Its rejection carries only fixed issuer, resource-server and JOSE reasons and a safe BearerError. No public proof factory is exposed.

OAuthServerException directly extends RevetsecException and is sealed to validation, store, transport, configuration and signing leaves. Construction is restricted. Messages, diagnostics and suppression never retain external callback failures or their data. COMMIT_OUTCOME_UNKNOWN and COMMIT_CONFIRMED_NOT_ADMITTED are distinct nontransient store infrastructure exceptions; reconcile either rather than blindly retransmit credential or subject-revocation work. Store corruption and invalid configuration remain configuration failures. Generic SPI unavailability is nontransient because its fixed internal classification cannot prove the cause. A future operation may classify a known timeout, I/O failure or request held back as transient; this never overrides UNKNOWN or interruption. Cooperative interruption preserves the interrupt flag and prevents transient classification.

Generic admission dependency/budget failures use `OAuthServerTransportException` with `SERVICE_UNAVAILABLE`, a nontransient reason. This includes client-repository, client-secret-verifier, grant-policy and identity-assertion-authorizer throws or null results, including failures while constructing a callback result. It does not imply that the authoritative store failed. CIMD transport failures retain the specific `CLIENT_METADATA_UNAVAILABLE` reason, an identity provider whose keys cannot be fetched has the reason `IDENTITY_ISSUER_UNAVAILABLE`, store failures retain their store reasons and signing failures retain `SIGNING_FAILED`. A returned trusted consent, continuing-policy or identity-assertion decision that violates the checked resource/scope/subject/refresh constraints uses `CONFIGURATION_INVALID`; it is not a client `invalid_request`. Both classes produce the same fixed local 503 `server_error` through `responseForFailure`, without consuming the pending credential. Known/uncertain earlier commit effects still take precedence over a later failure classification. Generic failures do not authorize automatic retries or metadata fallback.

The local HTTP boundary emits fixed JSON errors with no Location, no reflected error description, no-store/no-cache/no-referrer and bounded bodies/headers. Infrastructure fallback is always 503 server_error. Invalid and unknown clients share invalid_client, and so does a client without the code permission at the authorization endpoint; Basic authentication failure uses401 with a fixed Basic challenge, while rejection of a public client, of a secret in the form body or of a client assertion uses400. A body `client_id` that differs from a well-formed Basic header uses 400 `invalid_request` without a challenge. Introspection caller failure uses401. Invalid grants, reused refresh tokens and PKCE mismatch get the same invalid_grant answer; [their reasons](#rejected-token-requests) differ only on the server. Unsupported methods use405 and endpoint-specific GET/POST Allow. Consent denial redirects still require the existing authenticated, prepared-before-commit path.

OAuthServerObserver has synchronous caller-thread hooks and fixed operation kinds, including trusted grant/subject/issuer invalidation and store resealing. The internal dispatcher emits one will and one terminal hook during ordinary completion, contains hook failures through the existing dispatcher, restores interruption, and propagates VirtualMachineError. Events carry no request, URL, client, subject, grant, credential, key identifier or claims. The engine dispatches these hooks outside locks and store transactions. Terminal hooks describe the processing checkpoint before their callback runs. A final pure release guard runs after the terminal callback; callback delay can still withhold a service return, without a second terminal event. Raw receipts preserve effect truth despite such delay.

A fixed validation exception exposed by a trusted management method also completes its rejection event, with a null HTTP status, before the exception escapes. This includes a foreign-namespace maintenance key. Caller programming preconditions checked before the will event retain their ordinary exceptions and emit no event. Nonfatal terminal-hook faults are contained and interruption is preserved; fatal VM errors retain their propagation contract.

Metadata and JWKS publication serialize trusted configuration. A representation exceeding the configured response capacity is `CONFIGURATION_INVALID`, with one failure event and the fixed local 503 `server_error` translation, rather than a malformed-client rejection. HEAD must admit the full representation within that same cap even though its successful body is empty. Successful GET/HEAD cache headers, ETag and representation length remain paired. Unsupported methods retain the fixed 405 response without fetching keys. Provider and budget failures retain their existing unavailable boundary; publication is neither truncated nor given a larger cap automatically.

Do not log request credentials, sealed state, continuation handles, key identifiers or explicit credential-bearing response accessors. Preserve result distinctions and use a rejecting default when matching extensible outcomes. Success in an observer event is not a delivery receipt; event callbacks can affect whether final service output remains admissible.

Expected remote errors are fixed result variants. Infrastructure/corruption/signing/UNKNOWN stays typed and redacted; `responseForFailure` emits fixed 503 JSON with no Location. Observer hooks have fixed operation kinds, no credentials or identities, and one terminal event during ordinary completion. InteractionRequired has logical HTTP200; management/validation status is absent. Infrastructure faults never become invalid credentials or implicit retry approval.

### Rejected token requests

Three rejection reasons share one HTTP answer, `400 {"error":"invalid_grant"}`. Read the reason from
`OAuthTokenResult.Rejected.getReason()` or the observer's `didRejectEndpoint`. Keep it in server logs and metrics.
Do not return it to the client, because it tells the holder of a stolen credential that the credential was real.

| Reason | Meaning | What to do |
| --- | --- | --- |
| `REFRESH_REUSE` | The authenticated client presented a refresh token that had already been exchanged. The grant has ended, with all its access and refresh tokens, and the user must authorize the client again. | Alert on it. It can be a stolen token. It can also be an honest client that repeated a request after a lost response, or refreshed twice at once. The issuer cannot tell these apart. Check where the requests came from. If theft is possible, review what the grant was used for and consider `revokeSubject`. If one client causes it regularly, make that client refresh one request at a time and save the replacement before it uses it. |
| `PKCE_MISMATCH` | The code matches the client, resource and redirect of the request, but not the code verifier. The code is not used and no grant ends. | Usually a client that lost its verifier or mixed up two sign-ins. Repeated mismatches can mean that someone is trying a stolen code. Check the client and the source of the requests. |
| `INVALID_GRANT` | Every other case: the code or refresh token is unknown, has expired, belongs to another client, resource or redirect, its grant has ended, or your grant policy, your configuration or the client's current registration or metadata document no longer allows it. | Expected at a low rate. Investigate a sudden rise. |

An authorization code that is presented a second time also ends its grant. It has no reason of its own: it reports
`INVALID_GRANT`, or `PKCE_MISMATCH` if the verifier is wrong, in which case the grant stays active.

A refused identity assertion reports `INVALID_GRANT` too, and `didRejectAssertion` reports the cause just before. See
[when a request is refused](enterprise-managed-authorization.md#when-a-request-is-refused).

A request reports one reason once, even when a store conflict made the issuer try again. If the store does not
confirm that the grant ended, the operation fails with a store reason such as `COMMIT_OUTCOME_UNKNOWN` and reports
no rejection. Presenting a used refresh token again reports `REFRESH_REUSE` each time until its record expires.
There are two exceptions. After `revokeSubject` or `revokeAllGrants`, the reason is `INVALID_GRANT`. It is also
`INVALID_GRANT` for a client with a metadata document whose grant has already ended, because the issuer no longer
fetches the document and so cannot authenticate the client.

The issuer checks the rest of the request first. A repeated refresh token in a request that names another resource, asks
for a scope outside the grant or has a malformed scope gets the reason for that error, and the grant stays active. The
same applies, with `INVALID_GRANT`, after you change `configurationVersion`, make a confidential client public, or move
a client between a registration and a metadata document.

### Rejected authorization requests

Five reasons say more than the HTTP answer. The answer is the same as for other unknown clients or malformed requests,
and the browser is never sent to the redirect URI.

| Reason | HTTP answer | Meaning |
| --- | --- | --- |
| `UNKNOWN_CLIENT` | `invalid_client` | Your client repository has no registration for the client ID, and it is not the URL of a metadata document that your issuer may fetch. At the revocation endpoint it is not a well-formed metadata URL or metadata documents are disabled. A failed client authentication, or a metadata document that is refused, has the reason `INVALID_CLIENT`. If an assertion of the client is the cause, `didRejectAssertion` reports it just before. It reports nothing about an unknown client or a refused document. |
| `UNAUTHORIZED_CLIENT` | `invalid_client` | The client may not use what it asked for. It is registered, but without `authorizationCodePermitted`, for example a machine, a resource server or a client that you switched off. Anyone can send an authorization request, so the answer does not show that the client exists. A code exchange, an identity assertion, a request of a client without `clientCredentialsPermitted` for a token for itself, or an introspection request gets `unauthorized_client`, but only after the client has authenticated as its registration requires. For an identity assertion, the registration lacks `identityAssertionPermitted`, or the client's metadata document does not list the grant type. |
| `REDIRECT_NOT_TRUSTED` | `invalid_request` | The redirect URI is not in the client's registration or metadata document, or it is a loopback redirect that your server options do not allow. This is the usual reason when a new client version fails to sign in. |
| `PKCE_REQUIRED` | `invalid_request` | The request has no S256 code challenge, or the code exchange has no code verifier. Usually the client does not support PKCE with S256. |
| `INTERACTION_REUSED` | `invalid_request` | The user had already approved or denied this interaction, for example with a second click or the back button. Start a new sign-in. |

`UNKNOWN_CLIENT` can occur on every endpoint and `PKCE_REQUIRED` also on the token endpoint. A code exchange that names
another redirect URI keeps the reason `INVALID_GRANT`.

## Manage storage and recovery

<a id="explicit-deployment-and-maintenance"></a>

### Initialize and maintain an admitted namespace

Before traffic, `initializeFreshIssuer()` is an operator assertion that the issuer namespace has never held grants or been restored. It returns a contextual `OAuthStoreCommitReceipt`: COMMITTED records factual initialization, CONFLICT reports an authenticated existing fence, and UNKNOWN requires authoritative reconciliation. The receipt does not establish current readiness or replace a fresh admitted operation. Absence cannot prove freshness. Do not call it to repair a lost fence. `establishNewSubject(subject)` similarly asserts first registration of a never-used subject; normal approval/status/revocation requires an established permanent subject fence. UNKNOWN is a typed uncertainty and never permission to retry blindly. Restored databases and lost permanent fences require the deployment recovery procedure before traffic.

`warmUp()` checks configured signing capability and an existing issuer fence; it never initializes state or fetches arbitrary metadata URLs. Trusted grant, subject and issuer revocation use authoritative state; epoch advances are non-idempotent under UNKNOWN. `resealStoreEntry(key)` authenticates retained typed payloads and performs one namespace-bound version CAS without changing authority/retention. It returns a contextual factual receipt, including CONFLICT for absence/retention-expired rows/races and UNKNOWN for uncertain outcomes. Finite reseal can authenticate used or credential-expired state strictly before its original full retention; it preserves the floor, authorization payload and retention, releases no credential and never becomes FENCE_ONLY. Raw initialization/reseal do not require the service final-read checkpoint and preserve COMMITTED/UNKNOWN after late acknowledgement. Keep old decrypt keys until all retained rows, including permanent fences, are migrated.

<a id="issuer-persistence-foundation"></a>

### Implement authoritative storage

The `com.revetsec.oauth.server` store SPI and carriers describe an application-owned durable backend.
`read` returns a coherent `OAuthStoreReadResult.Available` containing the exact key, entry or confirmed absence, and `StoreTimeObservation`; `Fenced` and `Unavailable` never mean absence. A time-unavailable observation can support only the narrow emergency fence path. `commit` checks all exact predicates and admission plus the required temporal condition for `TIMED`, then returns `OAuthStoreCommitReceipt`. COMMITTED means the requested mutation or barrier committed with its contextual validation timing; CONFLICT and the explicit capacity/admission/time refusals have zero effects. UNKNOWN requires reconciliation and never implies rollback or safe retry. A known requested commitment whose service output cannot be admitted becomes `COMMIT_CONFIRMED_NOT_ADMITTED`, not UNKNOWN. Zero-mutation barriers remain atomic and create no uncertain business mutation if their acknowledgement is unknown. A cache or example map does not supply durability or recovery protection.

Persist the key, opaque version, complete retainUntil instant (seconds and nanoseconds) and encrypted toSealedForm verbatim. Reconstruction
factories only validate bounded transport syntax; they never confer authorization. The storage grammar is
`revetsec:as:1:<issuer-digest>:<KIND>:<identifier>`, with canonical 43-character base64url SHA-256/256-bit
components. The issuer digest hashes the exact UTF-8 issuer spelling. ISSUER_STATE uses that digest as its
singleton identifier; SUBJECT_STATE hashes the issuer-local subject. Namespace separation and record kind are
part of authenticated storage binding. Treat every address, version and envelope as sensitive.

Besides the permanent ISSUER_STATE and SUBJECT_STATE, the kinds are INTERACTION, CODE, GRANT, ACCESS_TOKEN, REFRESH_TOKEN,
CONSUMED_ASSERTION and CLIENT_ACCESS_TOKEN. CONSUMED_ASSERTION marks a one-use assertion as used until it has expired.
The issuer writes one for each accepted client assertion and each accepted identity assertion, in the same commit as the
change that the assertion permits. Keep the marker until the stored retention time. For both kinds of assertion
this is the assertion's `exp` plus the maximum supported skew (60 seconds) and the longest allowed request (60 seconds),
rounded up to a whole second. This covers nodes with different settings during a deployment.
CLIENT_ACCESS_TOKEN is the access token of a machine, which belongs to no user and no grant. The issuer writes one for each
token request of a machine and never replaces it, except to mark it as revoked.
A schema that lists or checks the kinds must accept all nine. A store that uses the key text and
the kind as plain values needs no change.

ISSUER_STATE and SUBJECT_STATE have permanent retention `Instant.ofEpochSecond(Instant.MAX.getEpochSecond())`:
never TTL-delete or evict them. Other records have finite retention. Cleanup authority is distinct from credential
expiry; replay tombstones must survive through their descendant horizon. Retain decrypt keys until every retained
record, including permanent fences, has migrated. Encryption detects substitution, not authentic backup rollback.
Restored deployments must fence old grants before serving traffic.

The engine creates bounded transactions from complete observed read sets; applications cannot construct issuer transactions through a public factory. The unpublished PostgreSQL fixture exercises the store contract across independent JVMs on one authoritative primary. It supplies no shipped backend or arbitrary deployment guarantee.
Application store implementations must honor budgets; no library thread forcibly preempts a blocked callback.

<a id="internal-permanent-fences-and-store-coordination"></a>

### Preserve floors, fences and commit outcomes

The internal coordinator authenticates permanent issuer and subject revocation fences with random incarnation and checked monotonic epoch; grants and status records bind both. The schema-2 issuer root binds its admitted authority and immutable exact minimum `L`. Its outer floor equals `L`; subject and authorization records carry their own authenticated entity floors. Ordinary time passage never rewrites the issuer root. Healthy coherent store observations supply time; worker clocks are checked only for health and never advance `L` or entity floors. Every transaction retains exact issuer/entity versions and absences. A timed lower bound includes the selected authority observation and all relevant floors; the exclusive upper bound remains no later than the original applicable credential/policy expiry. Unsupported or future legacy floors close timed admission without clamping. Decoders reject outer schema 1, and Revetsec has no conversion from it.

Fresh issuer initialization is an explicit trusted deployment action using an ABSENT condition. A missing established issuer fence fails closed. Subject creation is likewise separate from established subject reads and revocation. An authoritative missing row cannot establish that a namespace is unused: the operator must know that it has never held grants or been restored. Restore recovery must advance the issuer fence before traffic resumes. Encryption detects substitution and corruption; it cannot detect rollback of an authentic database backup.

Store callbacks receive the remaining original monotonic budget. Client/CIMD/policy and signing are provisional preparation; the session freshly joins every complete entry fingerprint before the exact timed transaction. A full conflict retry repeats the relevant client and policy preparation under that original budget. Callback facts are recorded before post-callback health/deadline checks: a throw or null after entering a mutating write is uncertain, while a known durable commitment stays known even if acknowledged late. Interruption persists; fatal VM errors propagate. Only a zero-effect conflict permits bounded reload; UNKNOWN and confirmed requested commitment stop automatic retry. Normal output requires the minimum fresh issuer-root checkpoint and final budget/health/finite-bound check. Raw effect-only maintenance follows the separate [namespace maintenance receipt contract](#initialize-and-maintain-an-admitted-namespace). A completed, uncertain or invalid submitted session cannot be reused.

`revokeAllGrants()` and `revokeSubject(subject)` alone use `FENCE_ONLY`: exactly one existing permanent root epoch advances, with current authority/recovery admission, exact issuer/subject predicates, preserved incarnation, authority binding, `L`, entity floor and permanent retention. They cannot initialize roots or subjects, issue credentials, reseal, or serve as a fallback for timed work. Their postcommit minimum issuer-root acknowledgement accepts time unavailable and ignores clock generation/worker health; loss of current recovery admission or the original budget withholds acknowledgement while preserving known commitment.

The runnable issuer PostgreSQL source uses shared admission for ordinary operations, exclusive first-root activation, sorted strongest logical-key locks and changed entry-escrow buckets. It samples the supplied authority after lock waits, evaluates lower then upper bound before capacity and atomic mutation, and performs no read/failure cleanup or normal namespace-wide count/mutex. A current data-admission observation with an unadmitted clock profile exposes unavailable time so emergency fences remain possible while timed work closes. These owned one-primary fixtures do not qualify live witness integration or deployment throughput.

For an established namespace or a restored backup, keep serving admission closed while excluding old writers and following the [shared-clock migration and recovery contract](shared-clock-stores.md). Authentication of an old backup does not prove that its epochs, replay history or floors are current. If you accept [client assertions](#authenticate-clients-with-their-own-key) or [identity assertions](enterprise-managed-authorization.md), also wait until every assertion from before the restore has expired: one hour plus twice the `clockSkew`. The restored store can have lost the newest proofs of use, and `revokeAllGrants()` does not stop a replay of an assertion. Reconcile factual uncertain/late commitments before reopening; neither missing rows, successful construction nor a raw COMMITTED receipt grants that authority.

## Roll out configuration changes

### Configuration changes across restarts and nodes

A rebuilt issuer reads the existing authenticated grants; it does not rewrite them for its new settings.
Timing changes keep existing grants, within the limits that each grant stored. [Some registration edits](#registration-edits)
require new authorization. Use the same settings and registration security versions on all serving nodes.
A successful build checks local settings, not their effect on grants already in the store.

#### Retention and lifetime settings

You can change `accessTokenLifetime`, `clockSkew`, `totalDeadline` and `publicMetadataHttpCacheMaxAge` while
grants are live. Neither raising nor lowering them ends a grant.

First code redemption stores three limits with the grant: its absolute expiry, its maximum access lifetime and
its retention horizon H. H is the whole-second ceiling of this sum, under the settings at that moment:

`absolute expiry + maximum access lifetime + clockSkew + totalDeadline + publicMetadataHttpCacheMaxAge`

The issuer keeps the grant, its used code and its used refresh tokens until H, so that a replay or a revocation
can still end every token of the grant. No later configuration moves the three limits.

A refresh issues an access token that fits them. Its expiry is the earliest of:

- now plus the current `accessTokenLifetime`;
- now plus the maximum access lifetime stored with the grant;
- H minus the current sum of `clockSkew`, `totalDeadline` and `publicMetadataHttpCacheMaxAge`.

The issuer rounds this down to a whole second. The `exp` claim, `expires_in` and the stored record all use the result.

| Change | Effect on existing grants |
|---|---|
| Raise `accessTokenLifetime` | Later access tokens get the maximum stored with the grant. Only new grants get longer ones. |
| Raise `clockSkew`, `totalDeadline` or `publicMetadataHttpCacheMaxAge` | Shortly before the absolute expiry of the grant, refresh issues shorter access tokens. When fewer than 30 seconds would be left, it answers `invalid_grant`, as for an expired grant. It does not use the refresh token or revoke the grant, and current access tokens stay valid. |
| Lower any of the four | The lower value applies at the next refresh. H stays, so some records are kept longer than needed. Raising the value again is safe. |
| Change `refreshTokenIdleLifetime` | The next replacement refresh token gets the current value, but never outlives the absolute expiry. A refresh token that was already issued keeps its expiry. |
| Change `refreshTokenAbsoluteLifetime` | None. Only new grants use it. |
| Change `refreshTokenGracePeriod` | The next refresh of every grant uses the current value. |

For example, with the default settings a grant has a margin of 100 seconds. If you raise all three margin settings
to their maximum, 420 seconds in total, access tokens get shorter in the last 320 seconds of a seven-day grant,
and refresh is refused in the last 50 seconds. Thirty seconds is also the shortest `accessTokenLifetime` you can
configure; a token with less time left could expire before the client uses it.

An access token that was issued before you raised `clockSkew` gets the larger tolerance only until the end of its
own stored retention. After that, validation and introspection report it as inactive, on every node.

Raising a margin setting also raises how long a signing key must stay published. If the key snapshot declares an
earlier retirement, code exchange and refresh fail with 503 until the declaration is updated; they do not revoke
the grant. Update the [key declaration](oauth-server-key-lifecycle.md#persist-the-lifecycle-declaration) first.

Changing `clientAccessTokenLifetime` affects only new tokens of machine clients. Their records are kept until the expiry
plus the same three margins. A signing key must stay published for that long after it signed, so raise its declared
retirement before you raise this lifetime.

Nodes can run different timing settings during a rolling deployment, because each of them applies the same stored
limits. A token close to its expiry can then pass on one node and fail on another. The application key provider
must separately preserve publication and verification overlap across nodes and restarts, under the largest
margins in use.

#### Registration edits

You can edit a registration, or a client can edit its metadata document, while sign-ins and refresh tokens are in use.
The issuer compares each request with the current version:

| Edit | Pending sign-ins, codes and refresh tokens |
|---|---|
| Add a redirect URI, resource or scope, permit refresh tokens, or change the display name or the order of a list | They continue. A code still goes only to the redirect URI that the user approved, and no grant gets more than was approved. |
| Remove the redirect URI that was used, the approved resource or one of the approved scopes | Refused, without a change to the grant. |
| Remove a redirect URI, resource or scope that the sign-in did not use | They continue. |
| Withdraw the refresh permission | Refresh is refused, without a change to the grant. A pending sign-in or code still gives an access token, but no refresh token. |
| Withdraw the authorization-code permission | Refused, without a change to the grant. |
| Withdraw the permission to use identity assertions | No new token. This grant has no pending sign-ins, codes or refresh tokens. |
| Make a public client confidential, or move a client from a secret to a key | They continue, and the client must now authenticate in the new way. |
| Make a confidential client public, move a client from a key back to a secret, or move a client between a registration and a metadata document | Refused. The user must authorize again. |
| Change `configurationVersion` | Refused. The user must authorize again. |
| Replace the secret verifier, a client secret or a client's keys, or move the secret between the Basic header and the form body | They continue. |
| Change `introspectionResources` | They continue. This allowlist applies to introspection only. |

Change `configurationVersion` when nothing from before may continue, for example because the client ID now belongs to
another application.

A refused request does **not** revoke the grant. Access tokens of users that were already issued stay valid, because their
online status checks do not read the client registration. The tokens of
[machine clients](#issue-tokens-to-machine-clients) are different: the registration is read at every use. Restoring the permission or version makes interactions, codes,
refresh tokens and the tokens of machine clients usable again until they expire. When access must end for good, also revoke the grant, the subject or all
grants. A refresh token that is presented a second time still ends its grant, also while a permission is withdrawn but
not after you changed `configurationVersion`, and so does a code unless the client may no longer use codes at all. The client can also still revoke its tokens after every
edit in the table, with one exception. It authenticates as its current registration requires, so a client that you made confidential
needs its secret or key. The exception is a client that last used a key from its metadata document. Once it has no key any more,
it [can no longer revoke](#revoke-grants-and-introspect-resource-tokens), unless you register it with a secret or a key. End its grants with `revokeGrant` or
`revokeSubject`.

#### Rollout procedure

Timing changes need no revocation. Follow this procedure for edits that require new authorization.

1. Classify the proposed edits against both tables and test them using the application's retained-grant
   inventory and store/key-provider contracts. Inventory sensitive grant-management references through
   trusted application state, such as `OAuthGrantContext.getGrantValue()`; do not log them. There is no
   built-in client-wide grant enumeration or bulk client-revocation API.
2. If existing grants must end, quiesce issuance, consent completion, code/refresh exchange and configuration
   writers on **all** old nodes. Drain their in-flight operations before changing authority. An operation
   admitted before a revocation fence may already have finished; revocation cannot recall a released result.
3. Revoke affected known grants with `revokeGrant`, or choose the broader `revokeSubject` / `revokeAllGrants`
   fence when the inventory or desired scope requires it. Those broader methods affect other grants too.
   Issuer-wide revocation also invalidates prior issuer-bound interactions; revoking one grant is not a
   purge of other pending consent. Obtain confirmed management completion. If an exception, UNKNOWN or
   a committed-but-not-admitted result leaves acknowledgement withheld, keep traffic closed and reconcile
   the factual commit outcome under the store recovery contract; do not assume rollback or retry credentials.
4. Deploy consistent settings, registration versions and durable key-provider declarations on every serving
   node. Preserve permanent issuer/subject roots, authority bindings, floors, existing retain-until values
   and required verification keys. Ordinary configuration changes need no envelope/payload migration.
   Never initialize a replacement root, reseal to extend H, delete live replay evidence, or grandfather old
   grants beyond their recorded bounds. Startup/restore admission remains a separate requirement.
5. Reopen traffic and require a new browser authorization/consent and S256 code exchange for affected
   clients. New grants use the new settings. Test that old credentials remain unusable even if configuration
   is rolled back. Expired rows may be cleaned only under their existing retention and store-time contract;
   deletion supplies no authority to recreate a missing family.

## Deployment obligations and evidence

| Application responsibility | Required boundary |
| --- | --- |
| Identity, authorization and browser/session lifecycle | Authenticate subjects, protect consent with session/CSRF controls, bind the browser separately from state, rotate application sessions when appropriate, escape display data and enforce resource authorization. Issuer interactions are not authentication proofs. |
| Durable state and trusted time | Qualify exact admitted authority/witness/recovery behavior, atomic post-wait predicates, loss/restore fencing, capacity, retained replay records and permanent roots. Worker clocks, encryption and example maps do not supply those guarantees. |
| Keys and configuration rollout | Own private-key custody, old decrypt/verify key retention, publication history and cross-node overlap. Coordinate incompatible policy/registration edits with revocation and new authorization; rollback must not resurrect old authority. |
| HTTP and operational failure handling | Preserve raw multiplicity and configured authority; bound acquisition before library calls; emit only returned admitted output; reconcile UNKNOWN and COMMIT_CONFIRMED_NOT_ADMITTED rather than guessing rollback or replaying credentials. |
| Actual deployment qualification | Select matching core/adapter/schema artifacts and qualify the actual platform, store, trusted time, recovery owner and clients. Type/API compilation or local fixtures do not close those gates. |

The [unpublished issuer PostgreSQL fixture](../verification/issuer-store/README.md) documents selected independent-JVM races, uncertain COMMIT and logical restore on one primary and host. Its receipts are bound to their exact artifacts and profiles; it supplies no shipped backend and does not qualify replica failover, cross-host recovery, power loss, live witness integration or arbitrary application stores. The self-issued example is explicitly volatile and disposable.

Historical reviews, browser/client receipts and release-owner API acceptance apply to their recorded artifacts. They do not establish current shared-profile, retained migration, deployment recovery or release approval. Use the current contracts above and preserve those evidence limits when selecting a deployment.

## Require client proofs

Set `OAuthIssuerDpopPolicy.withReplayCache(cache)` and map each online resource to its public origin with `publicOriginsByResource`. Share the cache across every accepting node and retain live entries through restart. Install the policy with `dpopPolicy`. Select required clients with `OAuthServerClientRegistration.Builder.requireDpop(true)`. A registration setting and a proof at the token endpoint serve different purposes. The authorization thumbprint can constrain code redemption. Public refresh families retain the first binding. A confidential client still authenticates on refresh.

For a mixed endpoint pass all authorization and proof header values, the public method and raw path to `validateDpopCallerResult` on its proof branch. Keep the external origin pinned. Never derive it from arbitrary forwarded data. Reject ambiguous credentials without falling back. Check caller kind, local policy and scopes even for successful admission. Offline checks do not observe immediate revocation. See [deployment and rollback](migration-1.3.0.md).
