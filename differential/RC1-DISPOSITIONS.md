# JOSE and JSON comparator profiles and differences

This ledger describes the exact configured test profiles; it does not assert that
different libraries have identical defaults. The Maven pins are test-only:
Nimbus JOSE+JWT 10.11, jose4j 0.9.7, Jackson-core 2.23.0 and Tink 1.24.0.
RSA/EC verification shares JCA providers; Nimbus's Ed25519 path uses Tink. The
original protected header and signed input are never rewritten to make an oracle
accept a different algorithm.

The dependency refresh sections list the JSON corpus verdicts that changed between
Jackson-core versions: [2.18.8 to 2.22.4](#2026-10-28-dependency-refresh) and
[2.22.4 to 2.23.0](#2026-12-16-dependency-refresh).

| Input or capability | Revetsec | Nimbus 10.11 | jose4j 0.9.7 | Disposition |
|---|---|---|---|---|
| RS256/384/512, PS256/384/512, ES256/384/512, EdDSA positive fixture | Accept | Accept | Accept | Same checked subject, issuer, audiences and expiry. |
| RFC 9864 `Ed25519` positive fixture | Accept | Accept | Reject | jose4j does not register this fully specified algorithm name. Its ordinary EdDSA path is tested separately; no protected-header alias is installed. |
| `jku` or `x5u` header | Accept with the trusted key only | Accept with the configured fixed key | Accept with the configured fixed key, except unsupported Ed25519 | Same verdict: each ignores the key location and fetches nothing, and a token from another key is rejected. |
| Embedded `jwk` header | Reject | Accept with the configured fixed key | Accept with the configured fixed key, except unsupported Ed25519 | Revetsec's JWT profile rejects an embedded key. Both oracle harnesses use the explicit trusted key. |
| JWT `cnf` | Reject | Accept | Accept, except unsupported Ed25519 | Revetsec's bearer verifier excludes confirmation-bound credentials. The generic JWT oracle profiles do not enforce that bearer rule. |
| Present JSON-null `exp` | Reject | Accept | Reject | Nimbus's configured required-claim set checks claim presence, while its expiration-time accessor returns null and skips the time comparison. Revetsec requires a valid NumericDate; null never releases proof. |
| Changed signed input, wrong key, truncated/absent signature, extra/missing segments | Reject | Reject | Reject | Every original fixture receives every probe. |
| Wrong issuer/audience, expired/missing expiry, future nbf, unknown critical header, none, unallowed algorithm | Reject | Reject | Reject | Fixed-clock matched issuer/audience/expiry policies. |
| Duplicate protected alg or aud, wrong protected/payload root, string expiry, numeric issuer/audience | Reject | Reject | Reject | Duplicate names are rejected after unescaping; the original signed carrier is retained. |

Each of 32 JOSE fixtures receives 28 changes, in addition to its original checked
identity comparison. Two negative controls prove that the projection detects a
signature-verdict disagreement and a changed signed subject. Synthetic fixture
keys are public test keys; these are no account-backed provider observations.

The JSON corpus ledger is
[`json-corpus-verdicts.tsv`](src/test/resources/rc1/json-corpus-verdicts.tsv).
It covers all 318 vendored inputs. Of these, 302 have the same accept/reject
verdict; every shared acceptance has an equal typed tree. The 16 differences are
all Revetsec rejections and Jackson acceptances:

| Disposition | Inputs | Reason |
|---|---:|---|
| `BOUNDED_EXPONENT` | 3 | Revetsec's protocol profile bounds written and adjusted exponents to magnitude 10,000; Jackson can expose these numeric spellings as BigDecimal. |
| `UNICODE_SCALAR_MODEL` | 9 | Revetsec rejects unpaired escaped UTF-16 surrogates in string values. Jackson exposes those UTF-16 code units. An escaped unpaired surrogate in a member name rejects in both parsers. |
| `STRICT_UTF8_PROFILE` | 3 | Three UTF-16 auto-detection inputs. Revetsec accepts UTF-8 only. Invalid UTF-8 (code point beyond Unicode range, overlong sequence, encoded surrogate) rejects in both parsers. |
| `UTF8_BOM_PROFILE` | 1 | Revetsec rejects a leading UTF-8 BOM; Jackson consumes it. |

For `n_structure_null-byte-outside-string.json` (`5b 00 5d`), adding a leading or
trailing NUL makes Jackson auto-detect UTF-16 and expose `[]`. Revetsec rejects
both carriers. Those two mutation verdicts are explicit; the remaining 952
framing mutations are rejected by both. No byte carrier is recoded for agreement.

The two upstream `y_` files containing duplicate object names are rejected by
both configured parsers, following Revetsec's existing `DEVIATIONS.txt` and
Jackson's explicit strict-duplicate setting. The six accepted upstream `i_`
large-number cases preserve exact BigDecimal values; no double conversion or
precision rounding is used. The vendored `I_DECISIONS.txt` retains Revetsec's
original intended profile decisions.

Pin sources: [Nimbus release metadata](https://repo.maven.apache.org/maven2/com/nimbusds/nimbus-jose-jwt/maven-metadata.xml),
[jose4j upstream tags](https://bitbucket.org/b_c/jose4j/downloads/?iframe=true&spa=0&tab=tags),
[Jackson-core release metadata](https://repo.maven.apache.org/maven2/com/fasterxml/jackson/core/jackson-core/maven-metadata.xml),
[Tink release metadata](https://repo.maven.apache.org/maven2/com/google/crypto/tink/tink/maven-metadata.xml).
Nimbus's published POM declares Tink as an optional dependency; the comparator's
dedicated Tink test dependency makes that verifier available without adding it to core.

## 2026-10-28 dependency refresh

This refresh moved the comparator to Jackson-core 2.22.4 and Tink 1.24.0, from Jackson-core
2.18.8 and Tink 1.23.0; Nimbus 10.10 and jose4j 0.9.7 did not change. The suite
runs 930 JOSE and 1,310 JSON cases on JDK 17 and 21, and the report verifier
requires the complete case set with zero failures, errors or skips.

Jackson 2.22.4 rejects two corpus inputs that Jackson 2.18.8 accepted:

| Input | Revetsec | Jackson 2.22.4 | Disposition |
|---|---|---|---|
| `i_object_key_lone_2nd_surrogate.json` | Reject | Reject | An escaped unpaired surrogate in a member name is rejected by both parsers. |
| `i_string_UTF8_surrogate_U+D800.json` | Reject | Reject | The UTF-8 byte sequence encoding a surrogate is rejected by both parsers. |

These two inputs account for the difference between the 298 shared verdicts
under Jackson 2.18.8 and the 300 under Jackson 2.22.4. Explicit high- and
low-surrogate member-name controls also reject in both parsers. Jackson still
exposes escaped unpaired UTF-16 units in string values; that model difference
remains asserted. No core parser policy or accepted typed tree changed to obtain
agreement.

## 2026-12-16 dependency refresh

The comparator pins Nimbus JOSE+JWT 10.11 and Jackson-core 2.23.0, replacing 10.10 and 2.22.4;
jose4j 0.9.7 and Tink 1.24.0 did not change. The case set is the same: 930 JOSE and 1,310 JSON
cases.

Jackson 2.23.0 rejects two corpus inputs that Jackson 2.22.4 accepted:

| Input | Revetsec | Jackson 2.23.0 | Disposition |
|---|---|---|---|
| `i_string_not_in_unicode_range.json` | Reject | Reject | A UTF-8 sequence for a code point beyond U+10FFFF is rejected by both parsers. |
| `i_string_overlong_sequence_2_bytes.json` | Reject | Reject | An overlong two-byte UTF-8 sequence is rejected by both parsers. |

Apart from the three UTF-16 inputs that Jackson auto-detects, both parsers now reject every corpus
input that is not valid UTF-8, and the current TSV has 302 shared verdicts. Revetsec's parser and its accepted typed trees did not change.
