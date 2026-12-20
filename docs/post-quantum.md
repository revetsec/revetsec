# Post-quantum transition

A large quantum computer would break the public-key algorithms that most authentication protocols use today. This
page explains which Revetsec features depend on those algorithms, what applications can do now, what Revetsec
supports and what is planned. Revetsec uses the Java runtime's cryptography, so what is available depends on the
runtime. The application owns its TLS edge, its keys and its algorithm choices. Revetsec's defaults do not change:
JWT, access-token and ID-token validation still allow RS256 alone until the application names another algorithm.

## Understand why the transition matters

RSA and elliptic-curve cryptography, including P-256 and Ed25519, depend on problems that Shor's algorithm solves on
a large, fault-tolerant quantum computer. That covers RSA, ECDSA and EdDSA signatures, RSA-OAEP key transport, and
ECDH and X25519 key exchange, including in TLS. As of December 2026, no such computer is publicly known, and
estimates of when one could exist vary widely.

The two exposures differ in timing:

- **Recorded traffic.** Traffic protected by classical key exchange, and data encrypted with RSA-OAEP, can be
  recorded today and decrypted once such a computer exists. Secrets and personal data that must stay confidential for
  years are exposed now, because the recording happens first.
- **Future forgery.** A signature checked today is not weakened later. Once such a computer exists, private keys
  could be derived from published public keys, and tokens, assertions and metadata could be forged. Changing a
  signature algorithm needs every issuer and verifier to move, so preparation starts earlier.

Shor's algorithm does not apply to symmetric cryptography, and Grover's algorithm gives at most a quadratic speedup
for searching keys. Revetsec's sealing keys are 256 bits.

The replacements are standardized. NIST published its ML-KEM, ML-DSA and SLH-DSA standards in August 2024. For TLS
1.3, the hybrid key-exchange group `X25519MLKEM768` combines X25519 with ML-KEM-768.
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) defines ML-DSA for JSON Object Signing and Encryption (JOSE),
with the `AKP` key type, and [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) defines the X.509 key encodings
that Java uses.

## Know where Revetsec uses public-key cryptography

The table covers Revetsec's own features. For SAML, your application is the service provider (SP), and the identity
provider (IdP) is the system it trusts for sign-in. Revetsec implements no JSON Web Encryption.

| Area | Algorithms today | Recorded traffic | Future forgery | What you can do today |
|---|---|---|---|---|
| Outbound HTTPS from Revetsec: discovery, key sets, token, device, introspection, revocation and UserInfo | TLS key exchange configured by the runtime or the application's HTTP client | Exposed while a connection uses a classical group | Server certificates, checked by the runtime | Use a runtime that offers hybrid TLS and verify the negotiated group |
| OAuth issuer fetching a client ID metadata document (CIMD), its key set or the keys of a customer's identity provider | The Java TLS provider's named groups on an address-pinned connection | Exposed while a connection uses a classical group | Server certificates, checked against the original hostname | Verify the negotiated group on this connection separately |
| Inbound HTTPS to your application | The TLS of your server or edge, not Revetsec | Exposed while a connection uses a classical group | Server certificates | Enable the hybrid group where TLS terminates |
| SAML encrypted assertions and NameIDs | RSA-OAEP key transport with AES content encryption | Exposed: a recorded encrypted assertion could be decrypted once the SP's RSA private key can be derived | Not applicable | Release only the attributes you need, and keep responses out of logs |
| JWT and ID-token verification | RS256 by default; other RSA, ECDSA and EdDSA algorithms, and ML-DSA, when allowed | Not applicable | Exposed for classical algorithms | Allow ML-DSA when your issuer signs with it |
| Signing with [`JwsSigner`](https://javadoc.revetsec.com/com/revetsec/jose/JwsSigner.html) | RSA, ES256, ES384, Ed25519 and ML-DSA | Not applicable | Exposed for classical algorithms | Sign with ML-DSA once every recipient accepts it |
| OAuth client assertions (`private_key_jwt`) | RSA, ES256, ES384 and Ed25519 | Not applicable | Exposed: the private key could be derived from its registered or published public key | ML-DSA is not yet available |
| Identity assertions (ID-JAG) that the OAuth issuer accepts | RSA, ECDSA and Ed25519 | Not applicable | Exposed: the identity provider's private key could be derived from its published public key | ML-DSA is not yet available |
| Tokens from the OAuth issuer | RS256 | Not applicable | Exposed | ML-DSA is not yet available |
| SAML signatures | RSA and ECDSA with SHA-2; RSA with SHA-1 only under the opt-in [`SHA1_SIGNATURES`](https://javadoc.revetsec.com/com/revetsec/saml/SamlCompatibilityMode.html#SHA1_SIGNATURES) compatibility mode | Not applicable | Exposed | Depends on SP and IdP support |
| WebAuthn passkeys | COSE ES256, EdDSA and RS256 | Not applicable | Exposed | Depends on authenticator and browser support |
| State sealing, TOTP, recovery codes, password hashing, HMAC ID tokens, PKCE and key thumbprints | Symmetric primitives and hashes | The primitives are not affected by Shor's algorithm. TOTP secrets, recovery codes, passwords and client secrets still cross TLS (see the HTTPS rows) | Not affected by Shor's algorithm | Use hybrid key exchange on those connections (see the HTTPS rows); no Revetsec change is planned |

## Protect traffic recorded today

Most outbound requests use Revetsec's default
[`HttpClient`](https://docs.oracle.com/en/java/javase/27/docs/api/java.net.http/java/net/http/HttpClient.html) or
one you supply. Client ID metadata document fetches connect to a pinned IP address and use a separate
[`SSLEngine`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/javax/net/ssl/SSLEngine.html) with the
runtime's TLS named-group settings. Revetsec sets no named groups on either path. Inbound TLS belongs to your
application server or the edge in front of it.

- **Use a runtime with hybrid TLS.** JDK 27 and Oracle JDK 25.0.5 prefer `X25519MLKEM768` by default for TLS 1.3.
  Check your vendor's release notes for support and defaults on your exact update. The `jdk.tls.namedGroups` property
  can select only groups the runtime implements. See the
  [JDK 27 release notes](https://www.oracle.com/java/technologies/javase/27all-relnotes.html),
  [Oracle JDK 25.0.5 release notes](https://www.oracle.com/java/technologies/javase/25-0-5-relnotes.html) and
  [IBM Semeru security guide](https://www.ibm.com/support/pages/semeru-runtimes-security-guide).
- **Verify the negotiated group.** In TLS 1.3 the server selects from the groups the client offers. If both sides
  allow classical groups, a connection can still negotiate one. Check the actual group in TLS provider logs or
  with a JSSE handshake trace (`-Djavax.net.debug=ssl:handshake`) in a test environment. For a full handshake, look
  for the selected group in the server hello's `key_share`. See
  [RFC 9846, Section 4.2.8](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.2.8).
- **An `HttpClient` you supply.** If its
  [`SSLParameters`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/javax/net/ssl/SSLParameters.html)
  set named groups, include the hybrid group your deployment needs and verify it with the peer.
- **Inbound traffic.** Enable an appropriate hybrid TLS group on the load balancer, reverse proxy or server that
  terminates TLS for your application. Passwords, TOTP enrollment secrets, recovery codes, session cookies, SAML
  responses and bearer tokens travel between browsers and your application over that TLS.
- **Reduce what a recording would reveal.** A client secret recorded from a connection that used a classical group
  stays usable until it is rotated, so rotate client secrets once your token requests use hybrid key exchange. Keep
  refresh-token lifetimes bounded. For SAML, keep responses out of logs and long-term storage, and release only the
  attributes you need. A response reaches your assertion consumer service through the browser, so it also crosses
  the IdP's TLS, which only the IdP can move to hybrid key exchange.

On December 2, 2026, the NSA urged owners, operators and vendors of U.S. National Security Systems (NSS) to
accelerate their transition and prioritize Commercial National Security Algorithm Suite 2.0 (CNSA 2.0).
Where a hybrid exchange is needed, the advisory points to RFC 10024. See the
[NSA announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
and the [advisory PDF, hosted by AHA](https://www.aha.org/system/files/media/file/2026/12/national-security-agency-cybersecurity-advisory-immediate-actions-to-push-toward-post-quantum-december-2026.pdf),
as well as [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).

The draft CNSA 2.0 profile for TLS 1.3 specifies standalone ML-KEM-1024 for key establishment and ML-DSA-87 for
TLS signatures. Revetsec's ML-DSA support applies to JWS signatures. For an NSS deployment, assess the TLS stack and
the full system against the applicable requirements. See the
[draft CNSA 2.0 TLS profile](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-06#section-4).

## Keep signature algorithms replaceable

- **Inventory your signing keys.** List your signer and client-assertion keys, OAuth issuer keys, SAML SP signing
  keys and TLS certificates.
- **Name the algorithms you accept.** An allowlist derived from
  [`JwsAlgorithm.values()`](https://javadoc.revetsec.com/com/revetsec/jose/JwsAlgorithm.html#values()) or
  [`EnumSet.allOf(...)`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/util/EnumSet.html#allOf(java.lang.Class)),
  for example by removing the HMAC algorithms, grows when Revetsec adds algorithms. Such a set now includes the
  ML-DSA algorithms: on a runtime without ML-DSA, building a validator from it throws
  [`IllegalStateException`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/lang/IllegalStateException.html),
  and on a runtime with ML-DSA, the validator accepts ML-DSA tokens signed by `AKP` keys in its key set. Change an
  allowlist together with the issuer's key set.
- **Prefer keys that carry `alg`.** RFC 9964 requires it on `AKP` keys, so each ML-DSA key verifies exactly one
  algorithm.
- **Rotate with overlap.** Distinct key IDs and an overlap period let a new algorithm arrive without downtime.
  Practice it with [`JwksPublisher`](https://javadoc.revetsec.com/com/revetsec/jose/JwksPublisher.html), the
  [OAuth issuer key lifecycle](oauth-server-key-lifecycle.md) and
  [SAML metadata rollover](../examples/saml-metadata-rollover/README.md).
- **Keep lifetimes short.** Short token and assertion lifetimes make a change of algorithm or key take effect
  quickly.

Sealing keys are 256-bit symmetric keys, and no change to them is planned; see the
[sealing-key lifecycle](sealing-key-lifecycle.md).

## Sign and verify JWTs with ML-DSA

Revetsec signs and verifies JSON Web Signatures with ML-DSA-44, ML-DSA-65 and ML-DSA-87, as RFC 9964 and NIST's
ML-DSA standard define them: pure ML-DSA with an empty context. Name them with
[`ML_DSA_44`](https://javadoc.revetsec.com/com/revetsec/jose/JwsAlgorithm.html#ML_DSA_44),
[`ML_DSA_65`](https://javadoc.revetsec.com/com/revetsec/jose/JwsAlgorithm.html#ML_DSA_65) and
[`ML_DSA_87`](https://javadoc.revetsec.com/com/revetsec/jose/JwsAlgorithm.html#ML_DSA_87) in
[`JwsAlgorithm`](https://javadoc.revetsec.com/com/revetsec/jose/JwsAlgorithm.html). ML-DSA is never a default.

The JDK first shipped ML-DSA in JDK 24 and added the SHAKE256-512 digest used for ML-DSA ID-token hashes in JDK 25.
Backports depend on the vendor and update. Revetsec checks which algorithms the runtime provides. See
[JDK 24 release notes](https://www.oracle.com/java/technologies/javase/24all-relnotes.html) and
[JDK 25 security updates](https://docs.oracle.com/en/java/javase/25/migrate/security-updates.html).

Building a [`JwtValidator`](https://javadoc.revetsec.com/com/revetsec/jose/JwtValidator.html), a
[`JwtAccessTokenValidator`](https://javadoc.revetsec.com/com/revetsec/oauth/JwtAccessTokenValidator.html) or an
[`OidcClient`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcClient.html) that allows an ML-DSA algorithm the
runtime does not provide throws
[`IllegalStateException`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/lang/IllegalStateException.html),
and Revetsec never substitutes another algorithm.

### Verify tokens

```java
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwtValidator;
import com.revetsec.jose.RemoteJwksSource;
import java.net.URI;
import java.util.Set;

// Share this thread-safe key source across validators for this issuer.
var keySource = RemoteJwksSource
  .withUri(URI.create("https://login.example.com/.well-known/jwks.json"))
  .build();

// Share this thread-safe validator across requests for this issuer and
// audience. build() throws IllegalStateException if the runtime does not
// provide ML-DSA-65.
var validator = JwtValidator.withIssuer("https://login.example.com")
  .jwksSource(keySource)
  .expectedAudiences(Set.of("https://api.example.com"))
  // Keep RS256 while the issuer migrates; each key verifies only its own
  // algorithm.
  .allowedAlgorithms(Set.of(JwsAlgorithm.RS256, JwsAlgorithm.ML_DSA_65))
  .build();
```

Access-token validation accepts the same algorithms through its
[`allowedAlgorithms`](https://javadoc.revetsec.com/com/revetsec/oauth/JwtAccessTokenValidator.Builder.html#allowedAlgorithms(java.util.Set))
setting. For OIDC, add the algorithm to
[`idTokenSigningAlgorithms`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcClient.Builder.html#idTokenSigningAlgorithms(java.util.Set));
the client uses it only when the provider also advertises it. An ML-DSA ID token's `at_hash` and `c_hash` values are
the left 32 bytes of a 64-byte SHAKE256 output, as the OpenID Foundation's draft Token Hash Algorithm Implementer's
Guide describes. Building the client therefore also checks that the runtime provides SHAKE256-512, and throws the
same `IllegalStateException` if it does not. Signed UserInfo responses use ML-DSA only when it is the configured
[`userInfoSignedResponseAlgorithm`](https://javadoc.revetsec.com/com/revetsec/oidc/OidcClient.Builder.html#userInfoSignedResponseAlgorithm(com.revetsec.jose.JwsAlgorithm)),
and back-channel logout tokens accept the asymmetric algorithms of the ID-token set.

With `JwtValidator`, an ML-DSA signature of the wrong length fails as
[`SIGNATURE_MALFORMED`](https://javadoc.revetsec.com/com/revetsec/jose/JoseException.Reason.html#SIGNATURE_MALFORMED)
before any key lookup. A token whose `kid` names a key of another parameter set fails as
[`KEY_ALGORITHM_MISMATCH`](https://javadoc.revetsec.com/com/revetsec/jose/JoseException.Reason.html#KEY_ALGORITHM_MISMATCH),
and a token without a matching `kid` that no key fits fails as
[`UNKNOWN_KEY`](https://javadoc.revetsec.com/com/revetsec/jose/JoseException.Reason.html#UNKNOWN_KEY).
Access-token validation reports these as
[`JWT_REJECTED`](https://javadoc.revetsec.com/com/revetsec/oauth/AccessTokenValidationException.Reason.html#JWT_REJECTED)
with the same JOSE reason.

Classical and ML-DSA keys can share a key set during a migration; each token carries one signature. A key set uses an
`AKP` key only if its `alg` names a supported ML-DSA algorithm, its `pub` member has exactly that parameter set's
length, and it has no `priv` member. Such a key verifies only tokens with the same `alg`. Revetsec also refuses an
ML-DSA public key in which at least half of the packed `t1` coefficients lie within 63 of 0, 512 or 1,023 (from 0 to 63,
449 to 575 or 960 to 1,023). Some keys of that shape accept signatures that anyone can compute from the public key
alone. The check covers only these three bands; it is not a general check of key quality. A refused key is skipped for
the first check it fails, with its
[`JwkSkipReason`](https://javadoc.revetsec.com/com/revetsec/jose/JwkSkipReason.html) reported through
[`JoseObserver.didSkipJwk`](https://javadoc.revetsec.com/com/revetsec/jose/JoseObserver.html#didSkipJwk(java.net.URI,java.lang.Integer,com.revetsec.jose.JwkSkipReason)),
and the rest of the key set keeps working:

| Key (`AKP`) | Skip reason |
|---|---|
| With a `priv` member | [`PRIVATE_KEY_MEMBERS`](https://javadoc.revetsec.com/com/revetsec/jose/JwkSkipReason.html#PRIVATE_KEY_MEMBERS) |
| With an `alg` Revetsec does not support, such as a composite signature algorithm | [`UNSUPPORTED_ALGORITHM`](https://javadoc.revetsec.com/com/revetsec/jose/JwkSkipReason.html#UNSUPPORTED_ALGORITHM) |
| With an `alg` for another key type | [`ALGORITHM_MISMATCH`](https://javadoc.revetsec.com/com/revetsec/jose/JwkSkipReason.html#ALGORITHM_MISMATCH) |
| Without `alg`, or with a `pub` of the wrong length | [`MALFORMED_KEY`](https://javadoc.revetsec.com/com/revetsec/jose/JwkSkipReason.html#MALFORMED_KEY) |
| With at least half of its `t1` coefficients within 63 of 0, 512 or 1,023 | [`WEAK_KEY`](https://javadoc.revetsec.com/com/revetsec/jose/JwkSkipReason.html#WEAK_KEY) |
| On a runtime that does not provide its parameter set, or that decodes it to a different key | [`UNAVAILABLE_ALGORITHM`](https://javadoc.revetsec.com/com/revetsec/jose/JwkSkipReason.html#UNAVAILABLE_ALGORITHM) |

### Sign tokens

```java
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;

// This example needs a provider that generates ML-DSA key pairs.
// In production, load the pair from your key store.
KeyPair pair = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();

// Share this thread-safe signer across requests.
var signer = JwsSigner.fromMlDsaKeyPair(
  pair.getPrivate(),
  pair.getPublic(),
  JwsAlgorithm.ML_DSA_65);
// Construction calls no provider. warmUp throws JwsSigningException
// (SIGNING_UNAVAILABLE) now if this runtime cannot sign with ML-DSA-65.
signer.warmUp(Duration.ofSeconds(2));

// The header and claims are built as for any other signer.
String jwt = signer.fromHeaderAndClaims(header, claims);
```

The
[`JwsSigner.fromMlDsaKeyPair(privateKey, publicKey, algorithm)`](https://javadoc.revetsec.com/com/revetsec/jose/JwsSigner.html#fromMlDsaKeyPair(java.security.PrivateKey,java.security.PublicKey,com.revetsec.jose.JwsAlgorithm))
factory checks the algorithm, the algorithm names the keys report and the public key's exact encoding without calling
a provider. It refuses a key that fails these checks, a weak public key included, with
[`IllegalArgumentException`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/lang/IllegalArgumentException.html),
and it never reads the private key's bytes. Each signing operation signs with the parameter set's own engine,
verifies the signature against the checked public key, and only then releases the token, so a private key that does
not match the public key fails as
[`KEY_PAIR_MISMATCH`](https://javadoc.revetsec.com/com/revetsec/jose/JwsSigningException.Reason.html#KEY_PAIR_MISMATCH)
and nothing is released. On a runtime that does not provide the parameter set, or when that engine refuses a private
key of another parameter set,
[`warmUp`](https://javadoc.revetsec.com/com/revetsec/jose/JwsSigner.html#warmUp(java.time.Duration)) and every
signing operation throw
[`JwsSigningException`](https://javadoc.revetsec.com/com/revetsec/jose/JwsSigningException.html) with
[`SIGNING_UNAVAILABLE`](https://javadoc.revetsec.com/com/revetsec/jose/JwsSigningException.Reason.html#SIGNING_UNAVAILABLE).
Build the header and claims as in [JWS signing](../README.md#jws-signing).

- **Randomized signatures.** Every signing operation passes the provider the signer's own
  [`SecureRandom`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/security/SecureRandom.html), so
  ML-DSA signing is hedged: signing the same claims twice gives different tokens. A provider that ignores the supplied
  randomness and has none of its own would still sign deterministically; only the JDK's own provider and Bouncy
  Castle's have been tested. Revetsec offers no option for deterministic signing or HashML-DSA. Do not compare
  signatures, and do not expect a newly signed token to match a cached one.
- **Stored private keys.** Java releases differ in the PKCS #8 form they write for ML-DSA private keys. Check that
  each runtime you deploy can read back the key you store.
- **Key imports.** The [`KeyImports`](https://javadoc.revetsec.com/com/revetsec/KeyImports.html) helpers do not load
  ML-DSA keys. Pass keys from
  [`KeyPairGenerator`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/security/KeyPairGenerator.html),
  [`KeyFactory`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/security/KeyFactory.html) or
  [`KeyStore`](https://docs.oracle.com/en/java/javase/27/docs/api/java.base/java/security/KeyStore.html) directly.
- **Client assertions and the OAuth issuer.** They do not use ML-DSA. Calling
  [`ClientAssertionSigningKey.withSigner(signer)`](https://javadoc.revetsec.com/com/revetsec/oauth/ClientAssertionSigningKey.html#withSigner(com.revetsec.jose.JwsSigner))
  with an ML-DSA signer throws `IllegalArgumentException`, and so does
  [`clientAssertionAlgorithms(...)`](https://javadoc.revetsec.com/com/revetsec/oauth/server/OAuthAuthorizationServer.Builder.html#clientAssertionAlgorithms(java.util.Set))
  on the issuer with an ML-DSA algorithm, and so does `allowedAlgorithms(...)` of an
  [`OAuthIdentityAssertionIssuer`](https://javadoc.revetsec.com/com/revetsec/oauth/server/OAuthIdentityAssertionIssuer.Builder.html#allowedAlgorithms(java.util.Set)).

### Publish the public key

```java
import com.revetsec.jose.JwksPublisher;
import com.revetsec.jose.PublishedJwk;
import java.util.List;

// The algorithm is required for ML-DSA keys (RFC 9964).
var key = PublishedJwk.withPublicKey(signer.getPublicKey())
  .keyId("ml-dsa-65-signing")
  .algorithm(signer.getAlgorithm())
  .build();

// Share this immutable publisher across key-set requests.
var publisher = JwksPublisher.withKeys(List.of(key)).build();
```

Building a published ML-DSA key without its algorithm throws `IllegalArgumentException`, and so does setting a
certificate chain on one: chains are not yet supported for ML-DSA keys. A
[`PublishedJwk`](https://javadoc.revetsec.com/com/revetsec/jose/PublishedJwk.html) reads the key's encoding without
calling a provider, so publishing needs no ML-DSA support in the runtime. For keys read from certificates, see the
[JWKS publication guide](jwks-publication.md#ml-dsa-keys).

### Sizes and limits

| Measure | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| NIST security category | 2 | 3 | 5 |
| Public key | 1,312 bytes (1,750 characters) | 1,952 bytes (2,603) | 2,592 bytes (3,456) |
| Signature | 2,420 bytes (3,227 characters) | 3,309 bytes (4,412) | 4,627 bytes (6,170) |
| Key in a key set | About 1.8 KB of JSON | About 2.7 KB | About 3.5 KB |

Character counts are unpadded base64url, as they appear in a key set and a token. Choose the parameter set that your
issuer or your token recipients use. Before you allow ML-DSA, check:

- **Request headers.** Reverse proxies and servlet containers often limit request headers to 8 KiB, which an
  ML-DSA-87 bearer token approaches. Check every hop.
- **Cookies.** Browsers limit a cookie to about 4 KB. Keep ML-DSA tokens out of cookies, and store a server-side
  reference instead.
- **Token length.** The
  [`maximumTokenLength`](https://javadoc.revetsec.com/com/revetsec/jose/JwtValidator.Builder.html#maximumTokenLength(java.lang.Integer))
  setting defaults to 65,536 characters and accepts values down to 8,192. A lower value you set can refuse ML-DSA
  tokens: `JwtValidator` reports
  [`TOKEN_TOO_LARGE`](https://javadoc.revetsec.com/com/revetsec/jose/JoseException.Reason.html#TOKEN_TOO_LARGE), and
  `JwtAccessTokenValidator` reports
  [`MALFORMED_REQUEST`](https://javadoc.revetsec.com/com/revetsec/oauth/AccessTokenValidationException.Reason.html#MALFORMED_REQUEST).
- **Logout hints.** A sealed ML-DSA ID token exceeds the
  [`StateSealer`](https://javadoc.revetsec.com/com/revetsec/StateSealer.html) default of 3,800 characters. Keep such
  hints in server-side storage, or raise
  [`maximumSealedLength`](https://javadoc.revetsec.com/com/revetsec/StateSealer.Builder.html#maximumSealedLength(java.lang.Integer)),
  which accepts up to 16,384; see [OIDC logout](oidc-logout.md#retain-the-hint-explicitly).
- **Key sets.** By default a remote key set holds at most 500 keys and 1 MiB of JSON, which is about 290 ML-DSA-87
  keys. Raise
  [`maximumResponseBytes`](https://javadoc.revetsec.com/com/revetsec/jose/RemoteJwksSource.Builder.html#maximumResponseBytes(java.lang.Integer))
  on [`RemoteJwksSource`](https://javadoc.revetsec.com/com/revetsec/jose/RemoteJwksSource.html) if an issuer
  publishes more. A key set that [`JwksPublisher`](https://javadoc.revetsec.com/com/revetsec/jose/JwksPublisher.html) serves holds at most 100 keys and
  256 KiB, about 74 ML-DSA-87 keys.

## Plan for what comes next

These are directions, not commitments; each depends on standards, provider support and testing. No release or date is
set.

- ML-DSA client assertions (`private_key_jwt`), once authorization servers advertise ML-DSA for client
  authentication. Client metadata documents with ML-DSA keys would follow.
- ML-DSA public keys in `KeyImports`, and certificate chains on published ML-DSA keys.
- An opt-in ML-DSA profile for the OAuth issuer, once resource servers verify ML-DSA. RS256 stays the issuer's
  default.
- Composite signatures that pair ML-DSA with a classical algorithm, once their JOSE registration is published.
- WebAuthn ML-DSA credentials, once authenticators and browsers support them. Existing passkeys would need new
  registrations.
- Post-quantum XML Signature and Encryption for SAML, once the algorithms are standardized and IdPs support them.
- SLH-DSA, once the Java runtime provides it.

Revetsec has no JSON Web Encryption, so ML-KEM in JOSE does not apply. TLS key exchange stays with the Java runtime
and your TLS edge.

## Check your deployment

- Which Java runtime runs Revetsec, and does anything you supply set TLS named groups?
- Which key-exchange group do your inbound and outbound TLS connections negotiate?
- Which algorithms does each validator allow, and which keys does each issuer publish?
- Is any allowlist derived from `JwsAlgorithm.values()` or `EnumSet.allOf(...)`?
- If you allow ML-DSA, are request-header, cookie, token-length and sealed-state limits large enough?
- Do your `JoseObserver` alerts cover
  [`UNAVAILABLE_ALGORITHM`](https://javadoc.revetsec.com/com/revetsec/jose/JwkSkipReason.html#UNAVAILABLE_ALGORITHM),
  [`WEAK_KEY`](https://javadoc.revetsec.com/com/revetsec/jose/JwkSkipReason.html#WEAK_KEY) and
  [`PRIVATE_KEY_MEMBERS`](https://javadoc.revetsec.com/com/revetsec/jose/JwkSkipReason.html#PRIVATE_KEY_MEMBERS)? A
  provider whose key is skipped for a `priv` member has published its private key, and one whose key is skipped as
  weak may have published a key under which anyone can sign. Either must rotate.
- Can each runtime you deploy read back your stored ML-DSA private keys?

## Know what this page does not claim

Revetsec makes no claim that any configuration withstands an attack by a quantum computer. Adding ML-DSA leaves every
other algorithm unchanged: TLS key exchange, SAML encryption and signatures, WebAuthn credentials and every classical
algorithm an application still allows keep their current exposure. Using ML-DSA or hybrid TLS does not by itself meet
any regulatory or procurement requirement; the system owner determines that. ML-DSA uses whichever installed JCA
provider offers it. Revetsec's tests use the JDK's own provider and Bouncy Castle's; hardware, PKCS #11 and other
third-party providers have not been tested. Revetsec does not observe or enforce TLS key-exchange groups. See the
[security boundary and non-claims](../SECURITY.md#security-boundary-and-non-claims).
