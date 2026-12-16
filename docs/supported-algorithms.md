# Supported Algorithms

This page covers the implemented JWS verification, bounded signing, JSON Web Key and OIDC ID-token profiles. The final section links the implemented access-token, OAuth client-assertion, SAML and standalone JWKS publication profiles. Dated provider observations retain their original source and environment scope. ML-DSA signing and verification need a runtime that provides the requested parameter set. ML-DSA public key publication reads the supplied key encoding directly.

Algorithms come from allowlists configured on the validating object, never from the message being validated. Names are compared exactly: JOSE `alg` values case-sensitively, and XML Signature and XML Encryption algorithms as exact URIs.

Each table has three kinds of entry:

- **Default:** accepted without configuration.
- **Opt-in:** accepted only after the application names it explicitly, sometimes as a [compatibility mode](compatibility-modes.md).
- **Never:** rejected under every configuration.

## JWS signature algorithms (`JwtValidator`)

| `alg` | Status | Key | Verified as (JCA name) | Signature length |
|---|---|---|---|---|
| `RS256` | Default | RSA | `SHA256withRSA` | the key's modulus length |
| `RS384`, `RS512` | Opt-in | RSA | `SHA384withRSA`, `SHA512withRSA` | the key's modulus length |
| `PS256`, `PS384`, `PS512` | Opt-in | RSA | `RSASSA-PSS` with SHA-256, SHA-384 or SHA-512, MGF1 with the same hash, a salt of 32, 48 or 64 octets and trailer field 1 (RFC 7518 section 3.5) | the key's modulus length |
| `ES256`, `ES384`, `ES512` | Opt-in | EC on P-256, P-384 or P-521, one curve each | `SHA256withECDSA`, `SHA384withECDSA`, `SHA512withECDSA`, over a DER encoding that Revetsec builds from the JWS signature | exactly 64, 96 or 132 octets |
| `Ed25519` (RFC 9864), `EdDSA` (RFC 8037) | Opt-in | OKP on Ed25519 | `Ed25519` | exactly 64 octets |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (RFC 9964) | Opt-in; needs a Java runtime that provides it | AKP whose required `alg` names exactly this algorithm | Pure ML-DSA under the parameter set's own name, the same as its `alg`, with an empty context and no parameters | exactly 2,420, 3,309 or 4,627 octets |
| `HS256`, `HS384`, `HS512` | Never in `JwtValidator` | none | | |
| `none`, in any case, and any other value | Never | | | |

- **Opt-in** means naming the algorithm in `JwtValidator.Builder.allowedAlgorithms`, which replaces the default: `Set.of(JwsAlgorithm.RS256, JwsAlgorithm.ES256)` allows exactly those two. An empty set is refused. Allow only the algorithms your identity provider (IdP) signs with. Building a validator throws `IllegalStateException` on a runtime without an allowed ML-DSA algorithm; there is no fallback.
- **Matching is exact.** `rs256` is not `RS256`. In the allowlist, `Ed25519` and `EdDSA` are two separate algorithms: allowing one does not allow the other. They are aliases only between a key's `alg` and the token's `alg`, on an Ed25519 key.
- **HMAC.** `JwtValidator` verifies only with public keys, so `build()` throws `IllegalArgumentException` for an allowlist that names an HMAC algorithm. `OidcClient` supports explicitly opted-in ID tokens signed with a confidential client's secret at least as long as the hash output (32, 48 or 64 octets; RFC 7518 section 3.2); see [the OIDC profile below](#oidc-id-token-algorithms-oidcclient).
- **`none`** cannot be represented: there is no `JwsAlgorithm` for it, and a well-formed token with `alg: none` fails with `ALGORITHM_NOT_ALLOWED`, whether its signature segment is empty or not. So do `dir`, `RSA1_5`, the PBES2 algorithms, `ES256K` and every other value.
- **The signature's shape is checked before any key is looked up,** so a malformed signature never causes a key set fetch. An ECDSA signature must be exactly 64, 96 or 132 octets, with r and s from 1 to n - 1, the check for CVE-2022-21449; Revetsec makes it itself, on every Java runtime and with any provider. An Ed25519 signature must be 64 octets. An ML-DSA signature must be exactly 2,420, 3,309 or 4,627 octets for ML-DSA-44, ML-DSA-65 or ML-DSA-87. An RSA signature must be 256 to 2,048 octets, the modulus lengths the key rules allow, and after the key is selected exactly its modulus length. Anything else is `SIGNATURE_MALFORMED`.
- **Why DER for ECDSA.** Revetsec checks the fixed-length form itself and then verifies through the standard `SHAxxxwithECDSA` names, which works with any JCA provider, including hardware-backed and approved-mode ones. The exact-length check is needed either way: the JDK's own fixed-length (P1363) verifier accepts some signatures that are too short, and without the check a zero-padded signature would verify through DER.

## Bounded signing (`JwsSigner`)

The application supplies a private key and an inspectable public key. `fromRsaKeyPair` checks and snapshots the RSA modulus/exponent; `fromEcKeyPair` accepts exactly ES256/P-256 or ES384/P-384 and snapshots the checked point/parameters; `fromEd25519KeyPair` fixes the wire algorithm to `Ed25519` and snapshots a canonical, non-small-order Ed25519 point; `fromMlDsaKeyPair` accepts exactly ML-DSA-44, ML-DSA-65 or ML-DSA-87 and copies the public key's exact SubjectPublicKeyInfo encoding, refusing a weak key. Factories perform no signing, entropy draw or provider probe, and retain private keys without exporting them. `warmUp(Duration)` explicitly signs and verifies a fixed noncredential probe.

| Algorithm | JCA signature | Parameters |
| --- | --- | --- |
| `PS256` | `RSASSA-PSS` | SHA-256, MGF1 with SHA-256, salt length 32, trailer 1 |
| `PS384` | `RSASSA-PSS` | SHA-384, MGF1 with SHA-384, salt length 48, trailer 1 |
| `PS512` | `RSASSA-PSS` | SHA-512, MGF1 with SHA-512, salt length 64, trailer 1 |
| `RS256` | `SHA256withRSA` | RSA PKCS #1 v1.5 with SHA-256 |
| `RS384` | `SHA384withRSA` | RSA PKCS #1 v1.5 with SHA-384 |
| `RS512` | `SHA512withRSA` | RSA PKCS #1 v1.5 with SHA-512 |
| `ES256` | `SHA256withECDSA` | P-256; strict DER-to-JOSE conversion, 64-byte signature |
| `ES384` | `SHA384withECDSA` | P-384; strict DER-to-JOSE conversion, 96-byte signature |
| `Ed25519` | `Ed25519` | Pure Ed25519, no prehash; canonical 64-byte signature |
| `ML-DSA-44` | `ML-DSA-44` | Pure ML-DSA, empty context; hedged with the signer's own `SecureRandom`; 2,420-byte signature |
| `ML-DSA-65` | `ML-DSA-65` | Pure ML-DSA, empty context; hedged with the signer's own `SecureRandom`; 3,309-byte signature |
| `ML-DSA-87` | `ML-DSA-87` | Pure ML-DSA, empty context; hedged with the signer's own `SecureRandom`; 4,627-byte signature |

The RSA, EC and ML-DSA factories refuse algorithms outside their own listed profiles. `ES512` and legacy `EdDSA` are verification-only; general signing does not add HMAC or Ed448. ML-DSA signing is hedged: every operation passes the provider the signer's own `SecureRandom`, so two signatures of the same input differ. A provider that ignores the supplied randomness and has none of its own would still sign deterministically; only the JDK's own provider and Bouncy Castle's have been tested. Revetsec offers no option for deterministic signing or HashML-DSA. On a runtime without the selected parameter set, `warmUp` and every operation fail with `SIGNING_UNAVAILABLE`. Every operation uses a fresh signing engine and verifies the output with the checked public projection before returning it. The JCA selects providers; Revetsec neither names one nor retries another algorithm when a key or provider refuses signing. Provider-backed, nonexportable private keys can be supplied when the selected provider supports the operation; real hardware-provider compatibility remains unproven.

The signer owns `alg`. A typed `JwtSigningHeader` supplies `typ` through `JwtType.JWT`, `JwtType.ACCESS_TOKEN` or `JwtType.CLIENT_AUTHENTICATION`, which serialize as `JWT`, `at+jwt` and `client-authentication+jwt`. It may also include `kid` and a 32-byte SHA-256 certificate digest as `x5t#S256`. That digest is of the DER certificate, not a JWK thumbprint. A typed `JwtClaimsSet` builds the payload, accepts `Instant` timestamps and reserves registered claim names for their typed setters. Issuance claims are unvalidated application input; they are separate from the checked `JwtClaims` returned by validation.

Calling `fromHeaderAndClaims(header, claims)` signs immediately with a two-second operation budget. The configurable form is `withHeaderAndClaims(header, claims).remainingBudget(budget).build()`; its builder performs no signing until `build()`. Both produce a signed compact JWT without requiring manual JSON serialization. The exact-byte `toCompactSerialization` API remains available: claims must be a strict UTF-8 JSON object with no duplicate members, at most 32 KiB, and are signed exactly as supplied. Header input is bounded to 4 KiB and compact output to 64 KiB; these fixed signer caps do not change validator limits.

The immediate method, signing builder's `build()` and `toCompactSerialization` explicitly release a credential. They do not validate the application's claim meaning, authenticate a user or make an authorization decision. Signer renderings and fixed `JwsSigningException` diagnostics contain no key, header identifier, claims or credential. The operation budget starts when signing begins; it does not set token expiration. Exhausted time budgets discard output. Providers run synchronously on the caller thread and must cooperate: Revetsec cannot interrupt a hung provider, and a caller with an original deadline must recheck it after this operation.

## Keys (JSON Web Keys)

`Jwks.fromJsonResult` returns only the usable keys and a fixed whole-document rejection when needed. Its static public result does not expose skipped-key counts, original input indices or per-key skip reasons, and it has no observer callback. `getKeys()` indices refer to the filtered usable list. Remote sources separately report fixed index/reason callbacks through `JoseObserver.didSkipJwk`; do not infer that static parsing has that diagnostic API.

A key set is parsed key by key. A key that breaks a rule is skipped, with a `JwkSkipReason` that a remote key source reports to `JoseObserver.didSkipJwk`, and is never used, not even for its public half. Only the document itself (not JSON, no `keys` array, an element of `keys` that is not an object, too large, too many keys) fails a key set.

| Key | Status | Rules |
|---|---|---|
| RSA (`kty: RSA`) | Accepted | A modulus of 2,048 to 16,384 bits, odd, and without the ROCA fingerprint (CVE-2017-15361). A public exponent `e` that is odd, at least 65,537 and below 2^32. `n` and `e` in minimal Base64urlUInt form. One exception: `n` may start with the single zero octet that a signed encoding puts before a modulus whose high bit is set. Revetsec removes it, so the key has the same thumbprint either way. |
| EC (`kty: EC`) | Accepted on P-256, P-384 and P-521 | Coordinates of exactly 32, 48 or 66 octets, each below the field prime, for a point on the curve, checked before the JCA builds the key, because the JCA accepts points off the curve. |
| OKP (`kty: OKP`) | Accepted on Ed25519 | `x` of 32 octets that decodes to a curve point (RFC 8032 section 5.1.3) of more than small order. |
| ML-DSA (`kty: AKP`) | Accepted where the Java runtime provides ML-DSA; elsewhere skipped as `UNAVAILABLE_ALGORITHM` | Requires `alg`, which names exactly one ML-DSA algorithm, and a `pub` of exactly 1,312, 1,952 or 2,592 octets in canonical base64url. A `crv` member is ignored. A key in which at least half of the packed `t1` coefficients lie within 63 of 0, 512 or 1,023 is skipped as `WEAK_KEY`. |
| Symmetric (`kty: oct`) | Never | Skipped as `SYMMETRIC_KEY`. |
| Any key with private members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, or `priv` on an AKP key) | Never | Skipped as `PRIVATE_KEY_MEMBERS`. |
| Other curves (such as secp256k1, Ed448, X25519 and X448) and other key types | Never | Skipped as `UNSUPPORTED_CURVE` or `UNSUPPORTED_KEY_TYPE`, unless an earlier rule gives another reason (below). |

A key is also skipped when its `use` is not `sig`, its `key_ops` does not include `verify`, its `alg` names an algorithm Revetsec does not have or one for another key type or curve, its `kid` is not a string of 1 to 256 characters, or its `x5c` certificate does not parse or holds another key. Spaces, tabs and line breaks inside the `x5c` text are ignored. [`JwkSkipReason`](../src/main/java/com/revetsec/jose/JwkSkipReason.java) lists the 14 reasons and the fixed order in which the checks run. When a key breaks more than one rule, the first check that fails names the reason: `use` and `key_ops` come before `alg`, and `alg` before `crv`. So a secp256k1 key with `alg: ES256K` (RFC 8812), an X25519 key with `alg: ECDH-ES`, or an AKP key whose `alg` names a composite signature algorithm, is skipped as `UNSUPPORTED_ALGORITHM`, and an X25519 key with `use: enc` as `NOT_A_VERIFICATION_KEY`. The runtime check, `UNAVAILABLE_ALGORITHM`, runs after every structural and weak-key check, so a malformed or weak AKP key is skipped for the same reason on every runtime. Only the `x5c` check runs later: an AKP key whose `x5c` fails is skipped as `CERTIFICATE_MISMATCH` where the runtime provides ML-DSA and as `UNAVAILABLE_ALGORITHM` elsewhere.

**The RSA exponent floor is 65,537.** RSA signature verification with a small exponent such as 3 is open to forgery in an implementation that parses the PKCS #1 v1.5 structure instead of re-encoding the expected value and comparing it (Bleichenbacher, 2006). The JDK's own provider re-encodes and compares, but Revetsec works with whatever JCA provider the runtime selects, so it refuses the setting instead: a key with `e` = 3, or any other exponent below 65,537, is skipped as `RSA_EXPONENT`. Revetsec knows of no IdP that publishes such keys. A provider that publishes a small exponent loses that key, and Revetsec has no compatibility mode for it. The same holds for any other encoding of `n` or `e` that is not minimal, and for standard base64 or padding in place of unpadded base64url: the key is skipped as `MALFORMED_KEY`.

**Each RSA key serves one algorithm (RFC 8725 section 3.1).** A key whose `alg` is present verifies only that algorithm. An RSA key without `alg` verifies a token only while the validator's allowlist holds exactly one RSA algorithm (one of `RS256` to `RS512` and `PS256` to `PS512`), and only for that one. A token that names such a key by its `kid` while two RSA algorithms are allowed fails with `KEY_ALGORITHM_MISMATCH`, which never refreshes the key set. A token without `kid` for which no key fits counts as an unknown key instead: it fails with `UNKNOWN_KEY`, and a remote key source refreshes for it at most once per unknown-key cooldown. An application that must allow two RSA algorithms needs keys that carry `alg`. EC and Ed25519 keys are bound to one algorithm by their curve, and AKP keys by their required `alg`.

> **Microsoft Entra ID publishes RSA keys without `alg`.** Every key in the Entra key sets read on 2026-09-27 lacked it. Under the default allowlist, `RS256` alone, those keys verify Entra's RS256 tokens. Allowing a second RSA algorithm, for example `Set.of(JwsAlgorithm.RS256, JwsAlgorithm.PS256)`, makes every Entra key unusable, and every Entra token then fails with `KEY_ALGORITHM_MISMATCH`. Keep the allowlist at one RSA algorithm for an Entra issuer.

**A key's `issuer` member binds it to one issuer.** A key with an `issuer` member verifies a token only when the member equals the token's `iss` exactly; otherwise the token fails with `KEY_ISSUER_MISMATCH`, which never refreshes the key set. A member that is present but not a non-empty string (`null`, a number, an array or `""`) skips the key as `MALFORMED_KEY`, so it is never usable for any issuer. This check comes after the validator's own: `iss` must first equal the configured issuer, or the token fails with `ISSUER_MISMATCH`.

**Microsoft Entra ID's shared key sets use one templated `issuer`.** In the `common` and `organizations` v2.0 key sets, the keys carry the `issuer` member `https://login.microsoftonline.com/{tenantid}/v2.0` (and in `common`, three keys carry the consumer tenant's own issuer). A member exactly equal to that template is bound to the token's `iss` only when the token's `tid` claim is a lowercase GUID string (`8-4-4-4-12` hexadecimal digits) and `iss` is exactly `https://login.microsoftonline.com/` + `tid` + `/v2.0`. Since `iss` must still equal the configured issuer, the template lets Microsoft's shared keys verify tokens for that one issuer and no other. Everything else is compared literally and fails with `KEY_ISSUER_MISMATCH`: another host, such as the sovereign clouds (`login.microsoftonline.us`, `login.chinacloudapi.cn`) or External ID (`ciamlogin.com`); another placeholder spelling (`{TENANTID}`, `{tid}`); a doubled placeholder; or anything after `/v2.0`. A tenant's own v2.0 key set carries that tenant's exact issuer, and the v1.0 key sets carry no `issuer` member at all. This was checked against Microsoft's key sets as read on 2026-09-27 and against test tokens signed with keys shaped like them; that observation did not verify a token signed by Entra. The implemented OIDC `common`/`organizations` policy additionally requires signature-verified tenant/issuer/key binding and an application tenant predicate; see [the issuer-policy guide](oidc-issuer-policy.md). Hosted Entra acceptance remains unproven.

**Entra's v1.0 and v2.0 tokens each need their own issuer and key set.** A v1.0 token, whose `iss` is `https://sts.windows.net/<tenant>/`, needs a validator with exactly that issuer and a source for the tenant's v1.0 key set, the `jwks_uri` of its v1.0 OpenID configuration. A v2.0 token needs the v2.0 issuer, `https://login.microsoftonline.com/<tenant>/v2.0`, and the v2.0 key set, the `jwks_uri` of `https://login.microsoftonline.com/<tenant>/v2.0/.well-known/openid-configuration`. The tenant's two key sets held the same keys when read, but only the v2.0 keys carry `issuer` members. None of them equals a v1.0 `iss`, and the template matches only a v2.0 `iss`, so a v1.0 token checked against any v2.0 key set, the tenant's own included, passes its signature check and then fails with `KEY_ISSUER_MISMATCH`. An application that accepts both versions needs a validator and a source for each.

## OIDC ID-token algorithms (`OidcClient`)

OIDC defaults to `{RS256}` and accepts the other asymmetric algorithms above only when explicitly allowlisted and advertised by the provider. `idTokenSigningAlgorithms` replaces the default set; it never accepts `none`. Normal signature, type, issuer, audience, nonce and date checks remain required.

ML-DSA ID tokens are opt-in and also need the `SHAKE256-512` digest: `at_hash` and `c_hash` are the left 32 octets of a 64-octet SHAKE256 output, following the OpenID Foundation's draft Token Hash Algorithm Implementer's Guide. Building the `OidcClient` checks both, and throws `IllegalStateException` if the runtime lacks either. A sealed ML-DSA ID token exceeds the `StateSealer` default of 3,800 characters, so keep ML-DSA logout hints in server-side storage or raise the sealer's limit; see [OIDC logout](oidc-logout.md#retain-the-hint-explicitly).

| `alg` | Status | Key | Minimum secret bytes / tag bytes |
|---|---|---|---|
| `HS256` | `HMAC_ID_TOKENS` compatibility mode and explicit allowlist | Exact confidential client-secret authentication value in UTF-8 | 32 / 32 |
| `HS384` | Same | Same | 48 / 48 |
| `HS512` | Same | Same | 64 / 64 |

HMAC never uses a public or symmetric JWK. A rotating supplier's value is captured once for the token POST and reused for its ID token. A multi-valued audience is rejected even when every audience is trusted. See [the compatibility-mode conditions and events](compatibility-modes.md#oidccompatibilitymodehmac_id_tokens). This mode applies to login and returned refresh ID tokens. Signed UserInfo still supports configured asymmetric algorithms only.

## JCA providers and Java runtimes

Revetsec pins the JCA algorithm names in the tables above, including `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` and, for ML-DSA ID-token hashes, `SHAKE256-512`, and never names or passes a provider, so the JCA selects a provider as it always does. Revetsec's own tests run on the JDK's providers; its ML-DSA tests also run with Bouncy Castle's. Whether other third-party, hardware and PKCS #11 providers verify DER-encoded ECDSA, RSASSA-PSS with fixed parameters, Ed25519, RSA PKCS #1 v1.5 and ML-DSA the way the JDK's providers do, or sign with ML-DSA, has not been tested. Revetsec's own checks (the signature shapes, the ECDSA range check, the key rules and the exponent floor above) run before any provider sees the signature or the key, whichever provider it is.

Known differences between Java runtimes:

- JDK 17's EC provider rejects a valid ECDSA signature whose x-coordinate of R is at least the group order n, which Java 21 and later accept. An honest signer produces one with probability below 2^-129, so this affects availability only.
- JDK 17's Ed25519 provider accepts a 65-octet signature. Revetsec's length check refuses it on every runtime.
- ECDSA signatures are malleable: when (r, s) verifies, so does (r, n - s), on every runtime. Never key a cache or a replay check on a token's signature bytes.
- ML-DSA first shipped in JDK 24. The JDK added SHAKE256-512 for uses such as ML-DSA ID-token hashes in JDK 25. Backports depend on the vendor and update. Revetsec checks which algorithms the runtime provides. See the [post-quantum guide](post-quantum.md#sign-and-verify-jwts-with-ml-dsa).
- Java releases differ in the PKCS #8 form they write for ML-DSA private keys. Check that each runtime you deploy can read back the key you store.

Remote key sources refuse to build on a runtime older than Java 17.0.3 (18.0.1 on Java 18), whose TLS and certificate checks are exposed to CVE-2022-21449, unless the application acknowledges it (see [compatibility modes](compatibility-modes.md)). A static key source does no I/O and has no such floor, and the ECDSA range check above protects its tokens on every runtime.

Revetsec leaves TLS named groups to the runtime's TLS configuration or to an injected HTTP client where one applies. See [Protect traffic recorded today](post-quantum.md#protect-traffic-recorded-today).

## Additional implemented profiles

| Area | Current profile | Details |
| --- | --- | --- |
| JWT access tokens | `JwtAccessTokenValidator` defaults to `RS256`; its public-key `allowedAlgorithms` replaces that allowlist and rejects HMAC. It can name ML-DSA on a runtime that provides it; otherwise `build()` throws `IllegalStateException`. The default requires the `at+jwt` type. | [Resource-server API and compatibility boundary](../README.md#resource-server-validation) |
| OAuth `private_key_jwt` | Client assertions use the shared `JwsSigner` and the six RSA profiles, ES256/ES384 and Ed25519, with explicitly configured key identifiers and audience. ML-DSA signers are refused with `IllegalArgumentException`. | [OAuth client guide](oauth-client.md#private-key-client-assertions) and [signing profile](#bounded-signing-jwssigner) |
| Standalone JWKS publication | `PublishedJwk` publishes generic RSA key material for RS*/PS* (not typed/restricted PSS containers), EC P-256/P-384/P-521 and Ed25519 public keys, with optional algorithm and certificate-chain metadata, and ML-DSA public keys, with a required algorithm and no certificate chain. Publication does not add signing algorithms to `JwsSigner`. | [JWKS publication algorithms and certificate rules](jwks-publication.md) |
| TOTP and recovery codes | Fixed HMAC-SHA1 / six ASCII digits / 30-second steps with 20-byte random enrollment secrets. Recovery codes have 128 random bits and domain-separated SHA-256 verifiers. Typed authenticated durable-record sealing uses the application StateSealer key set. | [TOTP profile and durable-state contract](totp-recovery.md) |
| SAML XML and Redirect signatures | RSA/ECDSA SHA-256/384/512 verification and connection-specific RSA-SHA1 compatibility follow the SAML service provider (SP) profile; generated SP signatures use RSA-SHA256. XML signature structure, digest and transform admission remain part of verification. | [SAML SP guide](saml-sp.md) and [compatibility registry](compatibility-modes.md#samlcompatibilitymodesha1_signatures) |
| SAML XML Encryption | AES-GCM with RSA-OAEP is the preferred profile. AES-CBC requires a per-IdP opt-in and a verified outer Response signature before decryption. RSA1_5 key transport is rejected. | [Encryption and decryption profile](saml-sp.md#metadata-encryption-and-logout) |

These profiles are implemented. Provider interoperability, mutation and review receipts qualify only their recorded source and tested configuration; see [the compatibility matrix](../COMPATIBILITY.md#interop-matrix).
