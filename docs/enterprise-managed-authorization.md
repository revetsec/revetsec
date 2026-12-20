# Enterprise-managed authorization (ID-JAG)

A company wants its employees to use your MCP server or API from an AI client without a consent page for each person.
The company's identity provider (IdP) decides who may use what. It gives the client a signed **identity assertion**:
"this user may use your application through this client". The client sends the assertion to your authorization server
and gets an access token. No browser is involved at your side, and an administrator can end the access at the identity
provider.

`OAuthAuthorizationServer` supports this as one more grant at its token endpoint. It is off until you configure it.

The format is the *Identity Assertion JWT Authorization Grant* (ID-JAG). Revetsec follows
[draft-ietf-oauth-identity-assertion-authz-grant-06](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.txt).
This is an IETF draft, not a finished standard, so a later Revetsec release may change this feature together with it.
The Model Context Protocol uses the same format in its [Enterprise-Managed
Authorization](https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/stable/enterprise-managed-authorization/2026-07-28/enterprise-managed-authorization.mdx)
extension.

## What you decide

Your application answers two questions, as an `OAuthIdentityAssertionAuthorizer`:

1. **Which identity providers do you trust, and for which customer?** Revetsec asks before it fetches anything or checks
   a signature. Look the connection up and do nothing else, because anyone can send an assertion.
2. **Who is this user in your application, and what may the client do?** Revetsec asks after every check has passed.

Revetsec asks both questions more than once in a request, so that [ending access](#ending-access) also works for a request
that is already running. Answer them without side effects, or with ones that can be repeated.

```java
OAuthIdentityAssertionAuthorizer authorizer = new OAuthIdentityAssertionAuthorizer() {
  @Override public Optional<OAuthIdentityAssertionIssuer> findIssuer(
      OAuthIdentityAssertionIssuerHint hint, Duration remainingTime) {
    // One issuer, tenant and audience tenant belong to at most one connection. If you find more than one, return empty.
    return connections.find(hint.getIssuer(), hint.getTenant(), hint.getAudienceTenant())
        // Pass the values that you stored, not those of the hint. Revetsec compares them with the assertion exactly.
        .map(connection -> OAuthIdentityAssertionIssuer.withIssuer(connection.issuer())
            .connectionId(connection.id())
            .tenant(connection.tenant())                  // null if the issuer belongs to this customer alone
            .audienceTenant(connection.audienceTenant())  // null if the identity provider sends none
            .build());
  }

  @Override public OAuthAuthorizationDecision authorizeIdentityAssertion(
      OAuthIdentityAssertionContext context, Duration remainingTime) {
    Account account = accounts.find(context.getConnectionId(), context.getIssuer(),
        context.getTenant(), context.getSubject()).orElse(null);
    if (account == null || account.isDisabled() || !account.mayUseClient(context.getClientId()))
      return OAuthAuthorizationDecision.deniedInstance();
    return OAuthAuthorizationDecision.withSubject(account.id())
        .authorizedScopesByResource(Map.of(context.getResource(), account.allowedOf(context.getScopes())))
        .build();
  }
};

// Create the server once at startup and share it across all requests.
OAuthAuthorizationServer server = OAuthAuthorizationServer.withIssuer("https://issuer.example")
    // ... the settings of your authorization server ...
    .clientAssertionAlgorithms(Set.of(JwsAlgorithm.ES256, JwsAlgorithm.RS256))
    .identityAssertionPolicy(OAuthIdentityAssertionPolicy.withAuthorizer(authorizer)
        .addressResolver(resolver)
        .build())
    .build();
```

`connections` and `accounts` are your own storage. `resolver` is the same kind of [address
resolver](oauth-server-application-contracts.md#opt-in-client-metadata-configuration-and-admission) that client metadata
documents need. The token endpoint, your routes and your adapter do not change. The server's metadata document then
lists the grant type `urn:ietf:params:oauth:grant-type:jwt-bearer` and the profile
`urn:ietf:params:oauth:grant-profile:id-jag`.

The [self-issued example](../examples/self-issued/README.md#access-without-a-browser) runs the whole path on your
computer with a synthetic identity provider. In your own tests, the fake provider of the [test
kit](../testkit/README.md) can play the customer's identity provider.

## Before you trust a connection

An identity provider that you trust can sign in as every user of its connection. So a connection must never come from a
form that a customer fills in alone.

- **Let the customer prove control of the issuer.** For example, set up single sign-on with this identity provider
  first, so that its administrator has to register your application there, or agree on the issuer in a contract. The
  knowledge of an issuer URL proves nothing, because these URLs are public. A sign-in by an ordinary employee shows only
  that they work there.
- **If several customers share the issuer, the tenant is mandatory.** Set `tenant(...)` and let the customer prove
  control of that tenant as well. Revetsec cannot tell that an issuer is shared. Without the setting, every customer of
  that identity provider whose assertions lack the `tenant` claim can sign in through this connection. With it, an
  assertion without the claim, or with another tenant, is refused.
- **Give one issuer and tenant to one connection only.** Put a unique constraint on these columns, together with the
  audience tenant if you use it. In the database, store an empty value instead of null in these columns, or use
  `NULLS NOT DISTINCT`, because most databases let several rows with null pass a unique constraint. In the builder, use
  null for such a value; it refuses an empty one. Refuse a second customer who enters the same values, and have a person
  look at it. If a lookup finds more than one connection, return empty.
- **Store the whole issuer as written.** Two customers' issuers can differ in the path alone, and
  `https://idp.example/a` and `https://idp.example/a/` are different issuers too. Store what the identity provider puts
  into `iss`. Revetsec refuses an assertion whose issuer is not exactly the one in your answer, so a database that ignores
  letter case does not let another issuer in.
- **The vendor of a client can run an issuer too.** Claude, for example, can sign assertions itself, with an issuer such as
  `https://identity.anthropic.com/issuers/<id>` that belongs to one Claude organization. Your customer has no single
  sign-on with it that could prove control. Let an administrator of the customer's workspace enter this issuer in your
  settings, and refuse it if another workspace has it already.
- **If one customer has several workspaces in your application,** the identity provider names the workspace in the
  `aud_tenant` claim. Set `audienceTenant(...)` to the value of the connection's workspace. An assertion for another
  workspace is refused, and so is an assertion with this claim if you did not set it.

The customer's administrator enters your values at the identity provider. Show them in your settings page, ready to
copy:

| Value | What to show |
| --- | --- |
| Audience, or authorization server | Your issuer identifier, exactly as in `withIssuer(...)`. |
| Resource | The address of the MCP server or API as in `resources(...)`. Its protected resource metadata names the same one. |
| Client ID | The ID that the client has at *your* server, which is not its ID at the identity provider. For a client with a metadata document it is the URL of that document. |
| Scopes | The scopes of that resource that the customer may grant. |

## Who the user is

The user is the combination of **connection, issuer, tenant and subject**. Store all four with the account and look it
up with all four. The same subject at two identity providers, or in two tenants, is two people.

- **Every account must be known to the issuer.** Call `server.establishNewSubject(accountId)` once for each account: when
  you create it, or when you first store the four values with an account that existed before. Otherwise each request for it
  fails with `STORE_CORRUPT`. Do not call it for every request, because it would hide that a user's revocation state was
  lost.
- **Email is not an identity.** The customer's administrator can put any address into an assertion. If you must find an
  existing account by `getEmail()`, do it only if you verified that this customer owns the address's domain, do it once,
  and store the four values with the account. Never do it across customers.
- **If your users sign in with OpenID Connect through the same identity provider,** the subject of an assertion is the
  `sub` that your application receives at that sign-in. The draft requires this in section 5.2. So you can store the four
  values at that sign-in, and need no email address. Test it, because the identity provider has to know that both belong to
  the same application.
- **For an issuer that the vendor of a client runs,** the subject means nothing to you yet. At the first use, find the user
  in this customer's workspace by `getEmail()`, and only if you verified this address for the account, or if you verified
  that the customer owns its domain. Then store the four values and use them from then on.
- **If your users sign in with SAML,** the subject of an assertion is usually *not* the NameID that your service
  provider (SP) receives. The identity provider sends the SAML identity in the claim `sub_id`, with the format
  `saml-nameid`. Read it with `context.getClaims()`. Its `issuer` must equal the SAML issuer that you stored for this
  same connection; otherwise one customer could name the users of another. Then compare `nameid` and whatever else
  identifies your SAML users, such as `nameid_format` and the qualifiers. Deny the request if the claim is missing or you
  cannot use it. The client then gets `access_denied`. The draft asks for `invalid_grant` in this case, which your
  decision cannot cause.
  [Okta's guide](https://developer.okta.com/docs/guides/xaa-validate-id-jag/main/) describes the fields.
- **To create an account at the first use,** create it, call `server.establishNewSubject(...)`, and then return the
  decision. Both steps must tolerate being repeated.
- **Other claims,** such as `acr`, `amr`, `auth_time` or `act` (an agent that acts for the user), are in `getClaims()`.
  Revetsec does not interpret them. If your policy depends on one, check it.

## What the client needs

The client must prove who it is, with a secret or with [its own
key](oauth-server-application-contracts.md#authenticate-clients-with-their-own-key). An assertion alone gives no token,
because anyone who saw it could use it. Public clients are refused.

A **registered client** also needs `identityAssertionPermitted(true)`. Its `allowedScopesByResource` limits what it can
get.

A **client with a metadata document** needs no registration. It must have a key, so `clientAssertionAlgorithms` must not
be empty; `build()` refuses an issuer that enables metadata documents and identity assertions without it. That setting
also changes how other clients sign in, so read [what to check
first](oauth-server-application-contracts.md#before-you-turn-it-on). Its document must list the grant type
`urn:ietf:params:oauth:grant-type:jwt-bearer`, besides what [every such
document](oauth-server-application-contracts.md#opt-in-client-metadata-configuration-and-admission) needs. The client
decides that itself, so check `context.getClientId()` in your authorizer, and use `allowedOrigins` of
`OAuthClientMetadataPolicy` as the hard limit. Its document is reused for as long as its HTTP caching headers allow. A
document without such headers is fetched for each request.

`allowedOrigins` also limits which websites your server asks. An unused assertion of an identity provider that you trust
makes the issuer fetch the document of the client that it names, before the client has proved anything. The assertion
stays unused if that fails, so each repetition can fetch again until it expires.

Products differ in what they send, and their documentation can change. Read the current pages of
[Claude](https://claude.com/docs/connectors/building/enterprise-managed-auth) and
[Okta](https://developer.okta.com/docs/guides/xaa-request-token-ex/openidconnect/main/), and test the connection with
the real product before you offer it to a customer. Claude also describes an *express setup*, which needs the extra field
`ema_setup_endpoint` in your token response. Revetsec has no setting for that field, so let administrators enter the
issuer in your settings instead.

## What Revetsec checks

| Part of the assertion | Rule |
| --- | --- |
| `typ` header | Exactly `oauth-id-jag+jwt`, so no ID token, access token or client assertion can be used here. |
| `aud` | Exactly your issuer identifier and nothing else. |
| `client_id` | The client that sends the request. |
| `iss`, `tenant`, `aud_tenant` | Exactly what your connection expects. |
| `exp` and `iat` | Required. At most 10 minutes apart by default; change this with `maximumAssertionLifetime`, up to one hour. `clockSkew` applies. |
| `jti` | Required. Each assertion works once, on all your servers together. |
| `cnf`, `authorization_details` | Refused, because Revetsec does not support what they ask for. |
| Signature | A current key of this issuer and an algorithm you allow for it: RS256 and ES256 by default. |

**Keys.** Revetsec reads `<issuer>/.well-known/openid-configuration` and then the `jwks_uri` in it. It connects only to
public addresses over HTTPS, follows no redirect and reads at most 64 KiB. Document and keys are kept in memory for as
long as their HTTP caching headers allow, from one minute to six hours, and ten minutes without such headers.
After expiry, only a temporary failure such as a timeout, HTTP 429 or a 5xx response permits reuse of matching keys
for up to 12 more hours. After a discovery issuer mismatch, a malformed document or a permanent HTTP refusal, the previous
keys work only until they expire. An unknown key ID makes Revetsec
look for new keys, but not for every request. If you give a connection its own `jwksSource(...)`, that source decides all
of this.

This is kept for 256 identity providers by default. If you trust more without a `jwksSource(...)`, raise
`maximumCachedKeySets` to at least their number. Otherwise someone who sends forged assertions that name your identity
providers in turn can cause new fetches with each request, because a dropped entry also forgets the last attempt.

**Resource.** The token is for exactly one of the resources in `resources(...)`. The assertion can name it in
`resource`, the request in its `resource` parameter, or both if they agree. If the assertion names several, the request
must choose one. If neither names any, the client must be permitted for only one. If the client may use none of the
resources in the assertion, the answer is `access_denied`.

Administrators type these addresses by hand. So for this grant, letter case in the scheme and host, a default port, and
an empty path instead of `/` do not matter. The token always carries your own spelling. `https://mcp.example` does not
stand for `https://mcp.example/mcp`.

**Scopes.** The token gets what the assertion, the request, the client and your server all allow. Scopes beyond that are
left out, and the response names the scopes that were granted. Your decision can narrow them further but never widen
them. If neither the assertion nor the request names a scope, `context.getScopes()` has every scope that the client may
have for this resource, so narrow them in your decision.

## Ending access

The token has the ordinary lifetime, five minutes by default, and there is never a refresh token. So the client asks the
identity provider again every few minutes, and a user whom the administrator removed is out after that time, or a little
more if the client still holds an unused assertion.

To end access at once from your side, always do two steps **in this order**: first stop new requests, then revoke what
exists.

| To end the access of | First | Then |
| --- | --- | --- |
| One user | Disable the account, so that `authorizeIdentityAssertion` refuses it. | `server.revokeSubject(accountId)` |
| A whole connection | Stop returning it from `findIssuer`. Refuse its accounts in `authorizeIdentityAssertion` too if they could come through another connection. | `server.revokeSubject(accountId)` for each of its accounts |
| One client | Refuse its ID in `authorizeIdentityAssertion`. | `server.revokeSubject(accountId)` for each user of the client |
| Whoever stole the secret or key of a registered client | Replace it in the registration, or [switch the registration off](oauth-server-application-contracts.md#one-role-for-each-client-id). | `server.revokeAllGrants()` |

The second step alone is not enough. It ends only existing access, and a client with an unused assertion can get a new
token right afterwards. The first step alone stops new tokens at once, but tokens that were issued before stay valid until
they expire.

In this order no request slips through, not even one that is already running. Revetsec asks `findIssuer` and
`authorizeIdentityAssertion` again after it has read the user's revocation state. A changed registration or secret is
different: a running request notices it only together with `revokeAllGrants()`, and not with `revokeSubject`.

**If a key of an identity provider was stolen,** its holder can sign in as every user of the connection. Revetsec can use
a withdrawn key until its [cached copy](#what-revetsec-checks) ends, up to 18 hours in the worst case. So withdraw the
whole connection as in the table, and restart your servers, which drops the cached keys. Trust the connection again when
the identity provider publishes only good keys. If the connection has its own `jwksSource(...)`, withdraw it in the same
way before you replace the keys there. Keys at the `jwks_uri` of a client with a metadata document have the same freshness limits.
After expiry, the issuer requires a successful refresh of those client keys.

`OAuthGrantPolicy` is **not** called for this grant. If it enforces your bans, use the same check in the authorizer.

To end one grant only, store `context.getGrantValue()` and pass it to `revokeGrant`. The value stays the same while one
request is processed. The grant does not exist before the request ends. If you call `revokeGrant` earlier, it finds
nothing and returns normally, and the grant can still come to exist. While the request may be running, refuse the user and
call `revokeSubject` as above, or call `revokeGrant` again after the `totalDeadline` of a request. A request can also fail
after you stored the value, so a stored value may belong to a grant that never existed. Revoking that does nothing.

## When a request is refused

The client gets a fixed `error_description`. It never repeats anything from the request. All problems with the trust or
the signature have the same text, so the text does not tell which identity providers you trust.

| Answer | Text | `didRejectAssertion` reports |
| --- | --- | --- |
| `invalid_grant` | The identity assertion was not accepted. | `MALFORMED`, `ISSUER_NOT_TRUSTED` or `KEY_OR_SIGNATURE` |
| `invalid_grant` | The identity assertion is for another server, client or organization. | `AUDIENCE` or `CLIENT_MISMATCH` |
| `invalid_grant` | The identity assertion has expired, is not valid yet, or is valid for too long. | `TIME` |
| `invalid_grant` | The requested resource is not available. | `RESOURCE` |
| `invalid_grant` | The identity assertion was already used. | `REPLAYED` |
| `invalid_target` | The requested resource is not available. | Nothing; the reason of the request is `INVALID_RESOURCE` |
| `invalid_scope` | None | Nothing; `INVALID_SCOPE` |
| `access_denied` | The user or the client may not use this resource. | Nothing; `ACCESS_DENIED`. It is your own decision, or the client may use none of the resources in the assertion |
| `unauthorized_client` | None | Nothing; `UNAUTHORIZED_CLIENT`. The registration has no `identityAssertionPermitted(true)`, or the client's metadata document does not list the grant type |
| `invalid_client` | None | The reason is `UNKNOWN_CLIENT` for an unknown client ID, otherwise `INVALID_CLIENT`: the secret is wrong or missing, or the client is public. If the client's own assertion is the cause, the report has the kind `CLIENT_AUTHENTICATION` |
| `unsupported_grant_type` | None | Nothing; `UNSUPPORTED_GRANT_TYPE`. Your server has no identity assertion policy |
| `invalid_request` | None | Nothing; `MALFORMED_REQUEST`. For example, `assertion` is missing, or the client authenticates in two ways |

While you set up a connection, watch `OAuthServerObserver.didRejectAssertion` with the kind `IDENTITY_ASSERTION`.
`ISSUER_NOT_TRUSTED` usually means that the stored issuer or tenant is not what the identity provider sends.

Some requests are not refused but fail with 503 and an `OAuthServerException`. The reason is in your logs, not in the
answer:

| Reason | Usual cause |
| --- | --- |
| `IDENTITY_ISSUER_UNAVAILABLE` | The identity provider did not answer. |
| `CLIENT_METADATA_UNAVAILABLE` | The website of a client with a metadata document did not answer. |
| `CONFIGURATION_INVALID` | The issuer has no usable address, for example because the policy has no `addressResolver` or the issuer is not a public `https` URL. Or your decision permits more than the context offers, or the access token does not fit `maximumRequestBodyBytes`. |
| `STORE_CORRUPT` | `establishNewSubject` was never called for this account. See [who the user is](#who-the-user-is). |
| `SERVICE_UNAVAILABLE` | Your authorizer returned null, threw an exception or took too long, or another dependency failed. |

A request that is refused or fails for one of these reasons does not use the assertion up, and the client can send it
again while it is valid. After `COMMIT_OUTCOME_UNKNOWN` or `COMMIT_CONFIRMED_NOT_ADMITTED`, the assertion can be used up
although the client got no token.

The first request of a new process can need four fetches: discovery document, the provider's keys, client document and
client keys. All of them share the `totalDeadline` of the request. If the time runs out, the request fails with 503, and
each document that arrived is kept as its caching rules allow. The next request fetches only the rest, and can usually do
so immediately.

A client's website that had its full `requestTimeout` and did not answer with the client's keys is left alone for 30
seconds, and for longer if that repeats. The client document is not affected: the next request asks for it again.

Once the cached keys of an identity provider have expired, a request fetches them again, after the provider's discovery
document if that has expired too. Each of the two fetches may take the `requestTimeout`, five seconds by default. Requests
that need the same provider's keys meanwhile wait for that fetch. What happens next depends on the provider:

- **It sends its keys.** They replace the old ones at once. An expired discovery document is never used, so a provider can
  move its keys to another address.
- **It does not answer in that time, or answers with a temporary error such as HTTP 429 or a 5xx response.** It is left
  alone for 30 seconds, and for longer if that repeats. Matching old keys keep working until 12 hours after they expired,
  and requests are not delayed until the pause ends.
- **The fetch timed out, but began with less than that time,** because your own lookups, the discovery document or the wait
  for a free fetch slot took long. This says nothing about the provider, so old keys are not used and the request fails
  with 503. The next request can try again at once. After two such requests within 30 seconds, every request that needs
  this provider's keys fails with 503 until those 30 seconds are over.

Each fetch holds one of the `maximumConcurrentFetches` slots, eight by default, and a provider that does not answer holds
its slot for the whole `requestTimeout`. If you trust many identity providers, raise this limit. Otherwise, when many of
them stop answering at once, for example because your own outbound network drops packets, most requests wait for a slot
and fail instead of using old keys.

Keep `totalDeadline` at least twice as long as `requestTimeout`, as it is by default. If it is shorter, a provider that
does not answer can use up a whole request. That request fails with 503 although old keys match, and the requests after
it use them.

Someone can still find out whether you trust a certain identity provider. If its keys are not cached yet, the answer takes
longer than for an unknown one, and if it does not answer, the request fails with 503. If clients with metadata documents
are enabled, anyone can try this. Otherwise it takes the credentials of a registered client. So do not rely on the list of
your customers' identity providers being secret.

## Operating it

- **Do not log the body of token requests.** It contains assertions, client secrets and tokens. Check your proxy and
  error reports too.
- **After a restore from a backup,** the newest proofs of use can be missing, and a captured assertion could work a
  second time. Keep the token and revocation endpoints closed for one hour plus twice the `clockSkew`. This covers
  client assertions and identity assertions with every permitted setting. If you accept no client assertions,
  `maximumAssertionLifetime` plus twice the `clockSkew` is enough.
- **Limit the rate** of requests to the token endpoint, as for every other grant. If clients with metadata documents are
  enabled, a request can cause a fetch before anyone has proved who they are.
- **Only classical algorithms** are possible: RSA, ECDSA and Ed25519. HMAC and ML-DSA are refused.
