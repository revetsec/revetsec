# Provider Samples

Providers often send messages that differ a little from the specifications: an HTTP 200 with an error in it, a key with a leading zero byte, the string `"False"` in place of a boolean. Revetsec keeps a set of small samples of such messages in [`src/test/resources/provider-samples/`](../src/test/resources/provider-samples/). The tests pass every sample to the public API, with the settings on this page, and compare the result with the expected one. A change that would break one of these providers therefore fails a test before a release.

A sample shows the shape of one message. It is not a copy: the host names, IDs and keys are made up, and only the members that matter are kept. The samples are not a certification of Revetsec or of a provider, and the tests do not contact any provider. A provider can change its messages at any time, so test the whole flow with your own tenant or application.

## Covered providers

### Discovery

The test configures only the issuer. It loads the document and then, except for `JwtAccessTokenValidator`, starts a login.

| Provider | Settings |
| --- | --- |
| Microsoft Entra ID, Gluu, LinkedIn, Nets eID, OneLogin, PayPal | `OidcClient` with its default algorithm, RS256 |
| Globus | `OidcClient` with `.idTokenSigningAlgorithms(Set.of(JwsAlgorithm.RS512))` |
| NHS login | The same, and a private-key client assertion signed with RS512 |
| LINE, Roblox | `OidcClient` with `.idTokenSigningAlgorithms(Set.of(JwsAlgorithm.ES256))` |
| Logto | `OidcClient` with `.idTokenSigningAlgorithms(Set.of(JwsAlgorithm.ES384))` |
| Apple, GitHub | `OAuthClient` |
| Amazon Cognito, Amazon EKS | `JwtAccessTokenValidator` |

### Key sets

`RemoteJwksSource` with its default settings loads the key sets of CILogon, ID.me, itsme, LINE, Naver, PayPal, Yahoo and Zoho, and one as large as the key set of the Azure Bot Framework. A token signed with a usable key of each set must validate. The samples also list the keys that Revetsec must skip, such as encryption keys and RSA keys that are too short.

### Token responses and device polling

| Provider | Settings |
| --- | --- |
| GitHub Apps, GitHub OAuth apps, Twitch | `OAuthClient` |
| GitHub Apps and Microsoft Entra ID, device authorization | `OAuthClient` |
| Google, device authorization | `OAuthClient` with `.googleDeviceAuthorizationCompatibility(true)` |

### Access tokens and ID tokens

| Provider | Settings |
| --- | --- |
| Amazon Cognito, Keycloak and Okta, access tokens | `JwtAccessTokenValidator` with `UNTYPED_ACCESS_TOKENS` and the settings in [Compatibility Modes](compatibility-modes.md) |
| Cloud Foundry UAA, client-credentials access tokens | The same, with `.requiredClaims(Set.of("authorities"))`. A user access token of UAA has no claim that an ID token lacks; read the note on UAA in [Compatibility Modes](compatibility-modes.md) first. |
| Cloud Foundry UAA, ID tokens | `OidcClient` |
| LINE web login, ID tokens | `OidcClient` with `.idTokenSigningAlgorithms(Set.of(JwsAlgorithm.HS256))` and `.compatibility(Set.of(OidcCompatibilityMode.HMAC_ID_TOKENS))`. The discovery document of LINE does not list HS256, so this needs `OidcClient.withProviderMetadata`. |

### SCIM

The requests of Microsoft Entra ID run with `ScimCompatibility.microsoftEntraIdInstance()`, those of Okta with `ScimCompatibility.oktaInstance()`. Both cover creating and changing users and groups, disabling a user and changing group members. For Entra they also cover setting and removing a manager.

### Passkeys

The responses of Safari, Chrome, Firefox and 1Password run with the default `WebAuthnRelyingParty` settings. They differ in their client extension results. See [WebAuthn browser compatibility](webauthn-browser-compatibility.md).

### SAML

In these samples, Revetsec is the service provider (SP) and receives messages from an identity provider (IdP).

| IdP | Settings |
| --- | --- |
| Okta, login that starts at Okta | `SamlCompatibilityMode.UNSOLICITED_RESPONSES` on the IdP |
| Shibboleth IdP, logout | `.decryptionCredentials(...)` on the SP |

## Messages that Revetsec refuses

Some samples must be refused. They record a decision, so that a later change to it is visible. The error answers of GitHub and Entra, such as a denied login, are in the set too. They end the operation with its rejected or closed result.

| Message | Result | What you can do |
| --- | --- | --- |
| Amazon Cognito user token without `aud` | `MISSING_CLAIM` | Request a resource binding, so that the token names your API. |
| Battle.net key with its modulus in standard Base64 | The key is skipped, and its tokens get `UNKNOWN_KEY` | No setting accepts this key format. |
| Cloud Foundry UAA ID token sent to an API | `JWT_REJECTED` (`MISSING_CLAIM`) | Send the access token. |
| itsme encrypted ID token | `ID_TOKEN_UNSUPPORTED` | Revetsec does not decrypt tokens. |
| KeePassXC registration with extension results in the signed data | `UNSUPPORTED_RESPONSE` | The user can choose another passkey provider. |
| Keycloak ID token sent to an API | `REQUIRED_CLAIM_MISMATCH` | Send the access token. |
| LinkedIn ID token without `nonce` | `NONCE_MISSING` | No setting accepts an ID token without the `nonce` that the request sent. |
| LinkedIn token response without `token_type` | `DOCUMENT_MALFORMED` | No setting accepts this response. |
| Okta login that starts at Okta, with a default RelayState | `REQUEST_BINDING` | Leave the default RelayState of the Okta application empty. |
| OpenAI, PayPal and Yahoo at the RFC 8414 address: a web page, a redirect and HTTP 500 | `UNEXPECTED_CONTENT_TYPE`, `REDIRECT_NOT_FOLLOWED`, `ENDPOINT_ERROR` | Use `OidcClient`, which does not ask that address, or [configure the endpoints](oauth-client.md). |
| Security key that cannot store a discoverable passkey | `CREDENTIAL_NOT_DISCOVERABLE` | The user can choose another security key or a platform passkey. |
| Shibboleth logout with an encrypted subject, without a key on the SP | Rejected | Configure `decryptionCredentials` on the SP. |
| Yahoo token signed with a 1024-bit RSA key | `SIGNATURE_MALFORMED` | Revetsec accepts RSA keys of 2,048 bits or more. The key set of Yahoo also has ES256 keys, which work. |
| Zoho ID token whose `iss` has no `https://` | `ISSUER_MISMATCH` | No setting accepts a different issuer. |

## Adding a sample

1. Add a JSON file to the directory of its group, for example `token-responses/<provider>-<difference>.json`. The other files of the group show the members that its test reads. Write the message by hand with only the members that matter, and keep the difference exact.
2. Use made-up IDs and the host names `example`, `example.com`, `example.net` and `example.org`, or names below them. Use the keys of `TestJwk.Fixture`, or create a key for the test. Never add a real token, key or customer name.
3. Add one line to `manifest.jsonl`, in the order of the file names.
4. Run `mvn -Dmaven.javadoc.skip=true test -Dtest='ProviderSample*Tests'`.

The line has these members, all of them strings:

| Member | Value |
| --- | --- |
| `file` | The path below `provider-samples/` |
| `provider` | The provider or product that sends the message |
| `quirk` | What is special about the message, in a few words |
| `source` | A public `https` URL that shows the message or describes it |
| `seen` | The date on which the source was last read, such as `2026-12-16` |
| `evidence` | `live` if the provider itself sent the message, `documented` if its documentation, its source code or a public report shows it |
| `expected` | `accepted`, or `refused: ` and the reason. A wrong reason shows the actual one in the test output. |

The test of a group fails if a file has no line, a line has no file, a host name is not reserved for examples, or the sample has a member that the test does not read. Add a sample that Revetsec must refuse in the same way. If a change in Revetsec alters an expected result, change the line in the same commit and add the new behavior to the CHANGELOG.
