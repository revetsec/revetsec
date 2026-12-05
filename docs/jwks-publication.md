# Standalone JWKS publication

`PublishedJwk` describes a public signature-verification key. `JwksPublisher` publishes an immutable set of those keys as JSON or prepared HTTP responses. Neither requires an OAuth authorization server, a private key, a store, or a running server.

## Publish an RSA key and certificate chain

For an application such as Cobalt that signs outbound RS384 assertions, publish the corresponding public key with the same `kid` used in those assertions:

```java
import com.revetsec.jose.JwksPublisher;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.PublishedJwk;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

// keyStore is an already loaded application-owned KeyStore.
// Its certificate chain must be leaf first, followed by its issuing certificates.
List<X509Certificate> chain = Arrays.stream(keyStore.getCertificateChain("epic-prod"))
    .map(certificate -> (X509Certificate) certificate)
    .toList();

PublishedJwk key = PublishedJwk.withPublicKey(chain.get(0).getPublicKey())
    .keyId("epic-prod")
    .algorithm(JwsAlgorithm.RS384)
    .certificateChain(chain)
    .build();

// Share this immutable publisher across JWKS requests.
JwksPublisher publisher = JwksPublisher.withKeys(List.of(key))
    .httpCacheMaxAge(Duration.ofHours(1))
    .build();

String publicJson = publisher.toJson();
```

Both the publisher and each published key expose JSON text through `toJson()` and a structured `JsonObject` through `toJsonObject()`:

```java
import com.revetsec.json.JsonObject;

JsonObject publicDocument = publisher.toJsonObject();
JsonObject publicKeyDocument = key.toJsonObject();
String publicKeyJson = key.toJson();
```

For RSA, EC and Ed25519 keys, the public key is the only required key-builder input: `keyId`, `algorithm`, and `certificateChain` are optional, and passing `null` to one of their setters clears it. ML-DSA keys also require `algorithm` (see [ML-DSA keys](#ml-dsa-keys)). The shorthand `PublishedJwk.fromPublicKey(publicKey)` builds that minimal key, so it refuses an ML-DSA key. Key type and public parameters are derived from the public key; no signing algorithm is inferred. Set `algorithm` explicitly when an integration requires it.

Publication supports:

| Public key | `algorithm` |
| --- | --- |
| Generic RSA material (`RSA` algorithm, no key-level PSS parameters), 2048–16384 bits under Revetsec's exponent and weak-key policy | Optional: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` |
| EC P-256 | Optional: `ES256` |
| EC P-384 | Optional: `ES384` |
| EC P-521 | Optional: `ES512` |
| Ed25519 | Optional: `ED25519` or the legacy `EDDSA` identifier |
| ML-DSA (X.509 SubjectPublicKeyInfo of ML-DSA-44, ML-DSA-65 or ML-DSA-87) | Required: the key's own `ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87` |

Incompatible key/algorithm combinations and unsupported key types are rejected. HMAC keys cannot be published: their shared secret is not public verification material. This API publishes signature-verification keys; it does not describe encryption keys.

Signing, import and publication have deliberately distinct key profiles. `JwsSigner.fromRsaKeyPair` can use a compatible typed/restricted `RSASSA-PSS` public key for a selected PSS algorithm, with fixed parameters and verification before signature release. `PublishedJwk` accepts generic RSA material only; it rejects those typed keys rather than dropping their restrictions. The import-only facade also excludes RSA-PSS containers. A signer's public snapshot is therefore not universally publication-ready. Use deliberately provisioned generic RSA material for an integration requiring this publication profile; do not relabel a restricted key or strip its parameters to force acceptance. The [public-only profile probe](../verification/key-publication-profiles/README.md) exercises these boundaries on the selected artifact.

## ML-DSA keys

An ML-DSA public key is published with the `AKP` key type of RFC 9964, which requires its algorithm. Set `algorithm` to the key's own `ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87`: `build()` throws `IllegalArgumentException` when it is missing, and `algorithm` throws it for another parameter set's algorithm. Certificate chains are not yet supported for ML-DSA keys, so `certificateChain` throws `IllegalArgumentException` for a non-empty chain, before it reads any certificate.

The key must report the algorithm `ML-DSA` or its parameter set's name, report the format `X.509`, and encode exactly its parameter set's SubjectPublicKeyInfo. A key in which at least half of the packed `t1` coefficients lie within 63 of 0, 512 or 1,023 is refused as weak, with `IllegalArgumentException`. The check covers only these three bands and is not a general check of key quality; see the [post-quantum guide](post-quantum.md#verify-tokens).

Publication reads the key's encoding without calling a provider, so it needs no ML-DSA support in the Java runtime. A signer's public key, or a key from `KeyPairGenerator` or `KeyFactory`, can be published directly; `KeyImports` does not load ML-DSA keys. A key read from a certificate, such as a `KeyStore` entry's, is published only when the runtime returns it as an ML-DSA key. On a runtime without an ML-DSA provider, the certificate parser can return such a key under its object identifier, and publication then refuses it with `IllegalArgumentException`. The JVM keeps each parsed certificate's key as first decoded, so on such a runtime the outcome for one certificate can depend on whether an ML-DSA provider was installed when the JVM first parsed it. Publish the key object from the provider that generated or stores it instead.

ML-DSA keys are large: an ML-DSA-87 key adds about 3,500 bytes to a key set. See [Sign and verify JWTs with ML-DSA](post-quantum.md#sign-and-verify-jwts-with-ml-dsa) for signing, verification and size limits.

## Certificate metadata

A configured chain emits `x5c` as standard base64 DER certificates, plus `x5t` and `x5t#S256` derived from the leaf certificate. Chains are not supported for ML-DSA keys. The SHA-1 `x5t` field supports integrations that require that identifier; it does not select the assertion's signature algorithm. The leaf must match the supplied public key. Certificates are checked for chain order, signature links and applicable key usage. Publication does not establish PKIX trust or check current certificate validity; the application owns certificate lifecycle and trust policy. A single leaf certificate is allowed, including a self-signed application certificate.

Public parameters and certificate encodings are snapshotted, so later changes to caller-owned objects do not alter a published key. A chain contains at most 16 certificates, each at most 64 KiB DER, and at most 128 KiB DER in total.

## HTTP responses

```java
import com.revetsec.jose.JwksResponse;

// The application chooses and registers a fixed endpoint such as /jwks.
JwksResponse prepared = publisher.responseFor("GET", ifNoneMatchHeader);
Integer status = prepared.getStatusCode();
var headers = prepared.getHeaders();
byte[] body = prepared.toHttpBody();
var document = prepared.getDocument(); // Optional<JsonObject>, present for GET 200 only.
```

Emit the prepared status, headers and bytes together, without JSON serialization or additional body encoding. `responseFor(method)` also works when no conditional header is present. Multiple `If-None-Match` field occurrences must be joined with commas; the framework adapters do that for you.

- GET returns `application/jwk-set+json`, a strong SHA-256 ETag, and `Cache-Control: public, max-age=N, must-revalidate`.
- HEAD preserves GET's headers, including its representation length, and emits no body.
- A matching `If-None-Match` returns 304 without a body. Weak tags, lists, and the wildcard are supported. Malformed conditional syntax is ignored; a combined conditional value over 8192 characters receives a non-cacheable 400.
- Other methods receive 405 with `Allow: GET, HEAD` and `Cache-Control: no-store`.

The outgoing HTTP cache max-age defaults to 60 seconds. `httpCacheMaxAge(...)` accepts whole seconds from zero to 24 hours; `null` restores the default, and `getHttpCacheMaxAge()` returns the configured value. This controls the `max-age` directive sent by `responseFor(...)` and the adapters. It does not expire or reload keys and has no effect on `toJson()` or `toJsonObject()`. Applications replace the immutable publisher when their published keys change.

A set contains at most 100 keys and at most 256 KiB of UTF-8 JSON. With 20-character key IDs, about 74 ML-DSA-87 keys or 97 ML-DSA-65 keys fit the 256 KiB limit; ML-DSA-44 sets reach the 100-key limit first. Duplicate configured key IDs are rejected. An empty set and keys without IDs are allowed.

## Soklet and Servlet routes

The adapters support standalone endpoints without any OAuth configuration:

```java
import com.revetsec.soklet.JwksMarshaledResponse;

// Soklet: prepared bytes, with the default response marshaler
return JwksMarshaledResponse.from(publisher, request);

// Soklet: typed Response body, serialized by the application
return com.revetsec.soklet.JwksResponse.from(publisher, request);

// Jakarta or javax Servlet: inside a servlet mapped to /jwks
ServletJwks.writeResponse(publisher, request, response);
```

The Soklet `Response` variant carries an immutable `com.revetsec.soklet.JwksResponse.Body` for successful GETs. It provides `getKeys()`, `toJsonObject()` and `toJson()` for inspection and application-owned serialization. It uses a weak ETag and leaves `Content-Length` to the application marshaler and transport. HEAD, 304 and error responses have no body object. The `MarshaledResponse` variant and both Servlet adapters preserve the strong ETag, prepared length and exact bytes.

See the adapter-specific examples in [Soklet](https://github.com/revetsec/revetsec-soklet/blob/main/docs/jwks.md), [Jakarta Servlet](https://github.com/revetsec/revetsec-servlet-jakarta/blob/main/docs/jwks.md), and [javax Servlet](https://github.com/revetsec/revetsec-servlet-javax/blob/main/docs/jwks.md). Soklet's default response marshaler supports these prepared HEAD responses without custom configuration; use a build containing the default HEAD handling fix described in the Soklet guide. The application owns TLS, endpoint routing, ingress limits, and any discovery or partner registration that advertises the URL.

## Rotation

Construct a replacement publisher containing the new and retained public verification keys, then replace the application's publisher reference atomically. Use unique key IDs and retain old keys for all outstanding signatures plus the applicable downstream HTTP caching period. Classical and ML-DSA keys can be published side by side while recipients move to a new algorithm; see [Keep signature algorithms replaceable](post-quantum.md#keep-signature-algorithms-replaceable). Replacing a snapshot changes the ETag when the published JSON changes; the publisher does not generate or rotate private keys.
