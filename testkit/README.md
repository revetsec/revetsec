# Test kit for applications

Test your application's sign-in, sign-out, API authorization and passkeys without an identity provider or a browser.

- `FakeOidcProvider` is an OpenID provider that runs inside your test. It signs real tokens with a key generated for that one test, and your application's own Revetsec client checks them as it would in production.
- `VirtualPasskeyDevice` is a browser on one origin with one device that keeps passkeys. It answers the JSON that your server sends to your page script, and your own relying party checks the signatures.

The kit works with any test framework. Nothing in Revetsec is replaced or switched off: your application keeps its real `https` issuer, its origins and its production settings, and only receives a different `HttpClient`.

## Add the dependency

Use Java 17 or newer and the same version of the kit and of Revetsec. Keep the kit in test scope.

```xml
<dependency>
  <groupId>com.revetsec</groupId>
  <artifactId>revetsec-testkit</artifactId>
  <version>1.3.0</version>
  <scope>test</scope>
</dependency>
```

If you are building from source, install the matching core and kit from the core repository root:

```sh
mvn -Dmaven.javadoc.skip=true -Dmaven.test.skip=true install
mvn -f testkit/pom.xml install
```

A named test module declares `requires com.revetsec.testkit;`, which also gives it `com.revetsec` and `java.net.http`.

## Sign a user in

Build your application with the fake provider's `HttpClient`, then let the test play the browser.

```java
FakeOidcProvider provider = FakeOidcProvider.fromIssuer("https://login.example.com");
App app = new App(provider.getHttpClient()); // the production wiring with another HttpClient

URI login = app.get("/login").redirectLocation(); // your route's redirect to the provider
FakeOidcCallback callback = provider.approve(login,
  JwtClaimsSet.builder().subject("alice").claim("email", "alice@example.com").build());
assertEquals(302, app.get(callback.getUri()).status());
```

| To get | Call |
| --- | --- |
| The browser's callback after the user signs in, or after the provider refuses | `approve(...)`, `reject(...)` |
| An `OidcAuthentication` or `VerifiedAccessToken` for a test that does not go through your routes | `signIn(...)`, `verifyAccessToken(...)` |
| A token to send to your own API or back-channel logout route | `issueAccessToken(...)`, `issueLogoutToken(...)` |
| An identity assertion from a customer's identity provider, for your own [OAuth issuer](../docs/enterprise-managed-authorization.md) | `issueIdentityAssertion(...)` |
| A token for a second API, through your client's token exchange or JWT bearer request | nothing more: the provider accepts its own valid access tokens that name a subject |
| A provider that is down or answers with an error, with or without more members such as Entra's `claims` | `disconnect(...)`, `failRequests(...)`, `restore()` |
| A provider that looks like yours, with its own endpoints, algorithm or `{tenantid}` issuer | `metadata(...)` and `signingAlgorithm(...)` on the builder |

The same rule applies to every token. The kit fills in the usual claims, your claims replace them, and `claimNull(name)` leaves one out. An `expiresAt(...)` in the past gives an expired token, and another `audiences(...)` gives a token for somebody else. `JwtClaimsSet` does not let you leave out `iss`, `sub`, `aud`, `exp`, `nbf`, `iat` or `jti`, only replace them.

## Answer a passkey request

Pass the device the text that your server sends to the browser, and send its answer to your server as your page script does.

```java
VirtualPasskeyDevice device = VirtualPasskeyDevice.fromOrigin("https://app.example.com");

String created = device.create(app.post("/passkeys/register/begin").body());
assertEquals(200, app.post("/passkeys/register/finish", created).status());
String answer = device.get(app.post("/passkeys/sign-in/begin").body());
assertEquals(200, app.post("/passkeys/sign-in/finish", answer).status());
```

| To get | Call |
| --- | --- |
| A password manager that syncs its passkeys and can save one without a prompt | `fromOrigin(...)` |
| A security key, for example as a second factor after a password | `securityKey(true)` on the builder |
| The passkey proofs of Revetsec for a test that does not go through your routes | `register(...)`, `signIn(...)`, `reauthenticate(...)`, `secondFactor(...)` |
| A copied security key | `rewindSignatureCounter()` |

The device refuses options as a browser does, for example the relying party ID of another site, a missing member or a member of the wrong JSON type. `create` and `get` then throw an `IllegalStateException` that starts with the browser's error, such as `NotAllowedError` or `SecurityError`.

This is not a complete check of your options. The device ignores `timeout`, `attestationFormats` and every extension input except `credProps` in `create`, so it accepts values there that a browser refuses. In the members it reads, it is sometimes stricter: a browser turns a number into text, for example, and the device answers with a `TypeError`.

[Test your app](https://revetsec.com/docs/test-your-app) has complete samples, the outcome that each failure gives, and how to move the clock.

## Test a proof-bound login

Enable `requireDpop(true)` on the fake provider and the client, set the client's browser key sealer, then opt into `requireDpopNonce(true)` on the provider. Exercise direct login, pushed authorization, UserInfo and refresh. Save the sealed key and reopen it on a new client. Keep the same provider alive. The fixture verifies real ES256 signatures, target and method, nonce and replay. Use a separate provider for network behavior.

## Drive SCIM requests

Build `ScimTestClient.withBaseUri(base).exchange(exchange).build()`. Supply a test exchange that selects one tenant's machine authentication and invokes the real handler. Use `postUser`, `findUsersByUserName`, `getUser` and `setUserActive`. Assert the HTTP status and exact entity tag before using the tag for a conditional change. The client never sends a network request. Treat request and response bodies as personal data. See [the lifecycle tests](../examples/account-lifecycle/README.md).

## Exercise a SAML callback

Create a fresh `FakeSamlIdentityProvider` with the trusted connection, entity IDs, redirect SSO endpoint, assertion consumer URL and test clock. Configure the service provider with `getIdentityProvider()`. Pass a real login redirect to `approve` or `reject`. Send the returned form bytes to the expected callback with its content type and the original browser state. Check denial and replay in separate attempts. Never log form bytes or credentials. Use an independent IdP for partner-specific behavior.

The fixture accepts an unsigned HTTP-Redirect login request and returns a signed response for HTTP-POST. Use a separate test service provider configuration without a signing key. Keep your deployment’s signing settings intact. The fixture rejects signed requests, HTTP-POST requests, forced or passive authentication and requested authentication context classes.

To consume a login once, use a one-use pending store. With a sealed pending cookie, a second, distinct valid response for the same login can still succeed. Test that case separately from replaying the identical response.

## Know the limits

A passing test shows how your application handles a provider's answers. It does not show that your registration with the real provider is right. The fake provider accepts any client secret and any redirect URI, shows no consent page, and uses neither TLS nor a browser. Keep one manual sign-in against the real provider.

Token exchange and the JWT bearer grant accept only an access token that the same provider issued, that is valid now and that names a subject. They do not check whether a client may exchange a token. They also do not check parameters that only some providers require, such as `requested_token_use=on_behalf_of` for Microsoft Entra ID.

The provider reads an `audience` parameter only for token exchange, where OAuth defines it. If your provider also reads it for another grant, the token you get in a test still names the issuer or the requested `resource`.

The virtual device runs none of your JavaScript. Its user always agrees and can always be verified. It creates only ES256 keys, sends no attestation, and cannot tell that a relying party ID such as `co.uk` is a public suffix. As in Chrome, a security key reports its AAGUID only if the options ask for attestation. Revetsec's options never do. Register and sign in on real devices too. [Browser differences](../docs/webauthn-browser-compatibility.md)

The kit does not cover:

- a client that exchanges an ID token for an identity assertion at the identity provider
- signed UserInfo responses and device login
- SAML encryption, unsolicited login and remote metadata, or a general-purpose SCIM transport
- a real browser: the kit opens no listener, so use another provider for a test that drives one

A request to any address the provider does not serve fails, and nothing is sent.

Never select the fake provider through configuration. It signs whatever it is told to, so an application must not have a setting that leads to it. Pass the `HttpClient` through a constructor that only your tests call.

Use one provider and one client per test, and one virtual device for each user. The provider holds at most 10,000 each of unused codes, unused pushed requests, unexpired access tokens and refresh tokens, and reports an error when it is full. A device holds at most 100 passkeys.

## Try the packaged kit

The consumer uses the installed kit as your tests would, once on the class path and once from a [named module](consumer/src/module-test/java/module-info.java) with only Revetsec and the kit beside it.

```sh
mvn -f testkit/consumer/pom.xml clean test
sh testkit/consumer/test-module-path.sh
```

## Prepare a kit release

The kit shares the core release tag and version. Set the literal release version in the kit and consumer POMs and the dependency example above. Set the kit's SCM tag to the matching core tag. Build and install the matching core first, then install the kit and run both consumers.

Set `JAVA_HOME` to Corretto 17 and `REVETSEC_JAVADOC_HOME` to the Corretto 26 JDK used by CI. From the core repository root, check the unsigned release build.

```sh
mvn -f testkit/pom.xml -Prelease -Dgpg.skip=true clean verify
```

This produces the main, sources and Javadoc JARs and the CycloneDX SBOM. The kit's only compile dependency is Revetsec itself.

The project owner includes both signed kits in the same local ZIP as core. Follow the [release runbook](../RELEASING.md) to prepare, verify and publish one deployment.
