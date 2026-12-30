/*
 * Copyright 2026 Revetware LLC.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.revetsec.internal;

import com.revetsec.internal.Limit.Unit;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import javax.annotation.concurrent.ThreadSafe;
import java.time.Duration;
import java.util.List;

import static java.util.Objects.requireNonNull;

/**
 * The R8 limits registry: one {@link Limit} per row, with the values approved at gate 5 (M1 plan, "Limits
 * registry") and the two rows added at gate 8 (G8-10). {@code FrozenLimitsTests} pins every row.
 * <p>
 * Every row is here, including rows whose consumers arrive in later milestones. A builder checks each setting with
 * the row's {@code require} method, and takes its default from the row.
 * <p>
 * <strong>Units.</strong> Sizes are bytes ({@link Unit#BYTES}; KiB = 1,024 and MiB = 1,048,576), lengths of Java
 * strings are UTF-16 code units ({@link Unit#CHARACTERS}), counts and nesting depths are {@link Unit#COUNT}, and
 * times are {@link Duration}s ({@link Unit#DURATION}). The JSON rows use the codec's conventions: depth counts a
 * scalar or empty container as 1 and each enclosing container as one more (M1 plan G7-6), and the exponent row
 * bounds the magnitude of the adjusted decimal exponent.
 * <p>
 * <strong>Zero</strong> is permitted by the following rows: {@link #JWKS_MAXIMUM_STALENESS} (never serve a stale key
 * set), {@link #DISCOVERY_MAXIMUM_STALENESS} (never serve a stale discovery document),
 * {@link #CLIENT_CREDENTIALS_RENEW_BEFORE} (renew only at expiry) and {@link #JOSE_CLOCK_SKEW} (compare times
 * exactly), and {@link #CIMD_MAXIMUM_FRESHNESS} (never reuse metadata). {@link #AS_CLOCK_SKEW} and {@link #AS_PUBLIC_METADATA_HTTP_CACHE_MAX_AGE} also permit zero. Every other row rejects zero and negative values.
 * <p>
 * <strong>Internal rows.</strong> The JSON structural rows other than {@link #SCIM_JSON_NODES} are fixed in 1.0.0:
 * the codec's profiles use their defaults, and their floors bind only if a row is ever made configurable.
 * <p>
 * <strong>Cross-field rules</strong>, checked at {@code build()} after each row's own check:
 * <ul>
 *   <li>requestTimeout &le; totalDeadline ({@link #requireRequestTimeoutWithinTotalDeadline});</li>
 *   <li>JWKS minimum TTL &le; default TTL &le; maximum TTL ({@link #requireJwksTimeToLiveOrder});</li>
 *   <li>JWKS unknown-kid cooldown &le; minimum TTL ({@link #requireJwksCooldownWithinMinimumTimeToLive}; M2-8, the
 *   owner's decision of 2026-09-28), so the limit of two key-set requests per cooldown holds back no refresh after
 *   expiry unless fetches were cut short;</li>
 *   <li>renewBefore &lt; maximumCacheDuration ({@link #requireRenewBeforeBelowMaximumCacheDuration});</li>
 *   <li>fallbackCacheDuration &le; maximumCacheDuration ({@link #requireFallbackWithinMaximumCacheDuration}).</li>
 * </ul>
 * <strong>Runtime rule for client-credentials tokens</strong> (gate 5, G5-3): a cached token's lifetime is its
 * {@code expires_in} capped at maximumCacheDuration, or fallbackCacheDuration when {@code expires_in} is absent
 * ({@link #clientCredentialsCacheLifetime}), so with the cross-field rule above no lifetime exceeds
 * maximumCacheDuration. The token is renewed min(renewBefore, lifetime / 2) before it expires
 * ({@link #clientCredentialsRenewalLeadTime}). So a 30-second token under the 60-second default is renewed after
 * 15 seconds, not re-fetched on every call.
 * <p>
 * The total deadline covers every exchange in one public call, and the per-request timeout each exchange (G5-5).
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
public final class Limits {
	private static final long KIB = 1_024L;
	private static final long MIB = 1_024L * KIB;

	// HTTP (R12)

	/**
	 * Response body of a token, metadata (discovery), UserInfo or introspection request: 256 KiB [16 KiB, 4 MiB].
	 */
	public static final Limit HTTP_RESPONSE_BODY_SIZE = Limit.fromAmounts("HTTP response body size", Unit.BYTES,
			256 * KIB, 16 * KIB, 4 * MIB);

	/**
	 * Response body of a JWKS request: 1 MiB [16 KiB, 4 MiB]. Microsoft Bot Framework publishes about 783 KB.
	 */
	public static final Limit JWKS_RESPONSE_BODY_SIZE = Limit.fromAmounts("JWKS response body size", Unit.BYTES,
			MIB, 16 * KIB, 4 * MIB);

	/**
	 * Keys in one JWKS: 500 [1, 1,000]. Microsoft Bot Framework publishes 222.
	 */
	public static final Limit JWKS_KEY_COUNT = Limit.fromAmounts("JWKS key count", Unit.COUNT, 500, 1, 1_000);

	/**
	 * Body of a non-2xx response: 16 KiB [1 KiB, 64 KiB]. A larger or encoded error body is dropped unread and the
	 * status is kept.
	 */
	public static final Limit HTTP_ERROR_BODY_SIZE = Limit.fromAmounts("HTTP error body size", Unit.BYTES, 16 * KIB,
			KIB, 64 * KIB);

	/**
	 * One HTTP exchange: 10 s [1 s, 60 s]. Must not exceed {@link #TOTAL_DEADLINE}'s setting.
	 */
	public static final Limit REQUEST_TIMEOUT = Limit.fromDurations("Request timeout", Duration.ofSeconds(10),
			Duration.ofSeconds(1), Duration.ofSeconds(60));

	/**
	 * Every exchange in one public call together: 15 s [1 s, 120 s].
	 */
	public static final Limit TOTAL_DEADLINE = Limit.fromDurations("Total deadline", Duration.ofSeconds(15),
			Duration.ofSeconds(1), Duration.ofSeconds(120));

	// JOSE

	/**
	 * A compact JWS or JWT serialization: 64 KiB [8 KiB, 1 MiB]. The compact form is ASCII, so its length in
	 * characters equals its size in bytes.
	 */
	public static final Limit COMPACT_JWT_SIZE = Limit.fromAmounts("Compact JWT size", Unit.BYTES, 64 * KIB, 8 * KIB,
			MIB);

	/**
	 * Clock skew allowed when a JWT's {@code exp}, {@code nbf} and {@code iat} are compared with the current time:
	 * 60 s [0, 5 min] (G8-10). Zero compares the times exactly.
	 */
	public static final Limit JOSE_CLOCK_SKEW = Limit.fromDurations("JOSE clock skew", Duration.ofSeconds(60),
			Duration.ZERO, Duration.ofMinutes(5));

	/**
	 * Oldest ID token accepted, measured from its {@code iat}: 5 min [1 min, 1 h] (G8-10). The age rule includes the
	 * clock skew: a token is too old when now - iat &gt; maximum age + skew.
	 */
	public static final Limit ID_TOKEN_MAXIMUM_AGE = Limit.fromDurations("ID token maximum age", Duration.ofMinutes(5),
			Duration.ofMinutes(1), Duration.ofHours(1));

	// JSON (internal in 1.0.0, except SCIM_JSON_NODES)

	/**
	 * JSON nesting depth for protocol documents (metadata, JWKS, token responses, JOSE): 32 [8, 64]. Internal.
	 */
	public static final Limit JSON_DEPTH_PROTOCOL = Limit.fromAmounts("JSON depth for protocol documents",
			Unit.COUNT, 32, 8, 64);

	/**
	 * JSON nesting depth for SCIM documents: 64 [8, 64]. Internal.
	 */
	public static final Limit JSON_DEPTH_SCIM = Limit.fromAmounts("JSON depth for SCIM documents", Unit.COUNT, 64, 8,
			64);

	/**
	 * JSON values in one protocol document: 100,000 [1,000, 1,000,000]. Internal.
	 */
	public static final Limit JSON_NODES = Limit.fromAmounts("JSON node count", Unit.COUNT, 100_000, 1_000,
			1_000_000);

	/**
	 * One JSON string, after unescaping: 1 Mi characters [16 Ki, 4 Mi]. Internal. The floor leaves room for
	 * {@code x5c} certificate chains.
	 */
	public static final Limit JSON_STRING_LENGTH = Limit.fromAmounts("JSON string length", Unit.CHARACTERS, MIB,
			16 * KIB, 4 * MIB);

	/**
	 * One JSON number's text: 1,024 characters [32, 4,096]. Internal.
	 */
	public static final Limit JSON_NUMBER_LENGTH = Limit.fromAmounts("JSON number length", Unit.CHARACTERS, 1_024,
			32, 4_096);

	/**
	 * Magnitude of a JSON number's adjusted decimal exponent: 10,000 [32, 100,000]. Internal. A floor of 32 keeps
	 * ordinary values such as {@code 123456789012} parseable.
	 */
	public static final Limit JSON_NUMBER_EXPONENT_MAGNITUDE = Limit.fromAmounts("JSON number exponent magnitude",
			Unit.COUNT, 10_000, 32, 100_000);

	// OAuth authorization response (R7)

	/**
	 * One authorization-response parameter: 8 KiB [2 KiB, 32 KiB].
	 */
	public static final Limit AUTHORIZATION_RESPONSE_PARAMETER_SIZE = Limit.fromAmounts(
			"Authorization-response parameter size", Unit.BYTES, 8 * KIB, 2 * KIB, 32 * KIB);

	/**
	 * A whole authorization-response query or form body: 32 KiB [4 KiB, 128 KiB].
	 */
	public static final Limit AUTHORIZATION_RESPONSE_QUERY_SIZE = Limit.fromAmounts(
			"Authorization-response query size", Unit.BYTES, 32 * KIB, 4 * KIB, 128 * KIB);

	// Bearer presentation and challenges

	/** Maximum bearer credential size, independent of the fixed header prefix allowance. */
	public static final Limit BEARER_CREDENTIAL_SIZE = Limit.fromAmounts("Bearer credential size", Unit.BYTES,
			64 * KIB, 8 * KIB, MIB);

	/** Maximum rendered WWW-Authenticate Bearer or DPoP field size, including escaping. */
	public static final Limit BEARER_CHALLENGE_SIZE = Limit.fromAmounts("Bearer challenge size", Unit.BYTES,
			8 * KIB, KIB, 64 * KIB);

	/** Resource challenge fields. */
	public static final Limit RESOURCE_CHALLENGE_FIELDS = Limit.fromAmounts("Resource challenge fields", Unit.COUNT, 32, 32, 32);
	/** Resource challenges. */
	public static final Limit RESOURCE_CHALLENGES = Limit.fromAmounts("Resource challenges", Unit.COUNT, 32, 32, 32);
	/** Resource challenge parameters. */
	public static final Limit RESOURCE_CHALLENGE_PARAMETERS = Limit.fromAmounts("Resource challenge parameters", Unit.COUNT, 32, 32, 32);

	/** DPoP nonce bytes. */
	public static final Limit DPOP_NONCE_BYTES = Limit.fromAmounts("DPoP nonce bytes", Unit.BYTES, 1024, 1024, 1024);
	/** DPoP resource nonce origins. */
	public static final Limit DPOP_NONCE_ORIGINS = Limit.fromAmounts("DPoP resource nonce origins", Unit.COUNT, 10_000, 10_000, 10_000);

	/** Step-up ACR values. */
	public static final Limit STEP_UP_ACR_VALUES = Limit.fromAmounts("Step-up ACR values", Unit.COUNT, 32, 32, 32);

	// DPoP proofs (RFC 9449)

	/**
	 * One DPoP proof: 8 KiB [2 KiB, 64 KiB]. A proof signed with ML-DSA-65 or ML-DSA-87 carries a key and a signature
	 * that do not fit in the default.
	 */
	public static final Limit DPOP_PROOF_SIZE = Limit.fromAmounts("DPoP proof size", Unit.BYTES, 8 * KIB, 2 * KIB,
			64 * KIB);

	/**
	 * How far a DPoP proof's {@code iat} may lie from the current time, in either direction: 60 s [10 s, 5 min].
	 */
	public static final Limit DPOP_PROOF_WINDOW = Limit.fromDurations("DPoP proof window", Duration.ofSeconds(60),
			Duration.ofSeconds(10), Duration.ofMinutes(5));

	/**
	 * Live entries in the in-memory DPoP replay cache: 65,536 [1, 1,000,000].
	 */
	public static final Limit DPOP_REPLAY_CACHE_ENTRIES = Limit.fromAmounts("DPoP replay cache entries", Unit.COUNT,
			65_536, 1, 1_000_000);

	// SAML and XML

	/**
	 * A decoded {@code SAMLResponse}: 256 KiB [16 KiB, 4 MiB]. The raw parameter is bounded at 4 * ceil(cap / 3)
	 * plus a whitespace allowance before decoding (G5-5).
	 */
	public static final Limit SAML_RESPONSE_DECODED_SIZE = Limit.fromAmounts("Decoded SAMLResponse size", Unit.BYTES,
			256 * KIB, 16 * KIB, 4 * MIB);

	/**
	 * XML element nesting depth: 64 [16, 256].
	 */
	public static final Limit XML_DEPTH = Limit.fromAmounts("XML depth", Unit.COUNT, 64, 16, 256);

	/**
	 * Attributes on one XML element: 64 [16, 256].
	 */
	public static final Limit XML_ATTRIBUTES_PER_ELEMENT = Limit.fromAmounts("XML attributes per element",
			Unit.COUNT, 64, 16, 256);

	/**
	 * XML elements in one document, counted by Revetsec during the parse: 10,000 [1,000, 100,000].
	 */
	public static final Limit XML_ELEMENTS = Limit.fromAmounts("XML element count", Unit.COUNT, 10_000, 1_000,
			100_000);

	/**
	 * One XML name: 1,000 characters [64, 10,000].
	 */
	public static final Limit XML_NAME_LENGTH = Limit.fromAmounts("XML name length", Unit.CHARACTERS, 1_000, 64,
			10_000);

	/**
	 * A SAML metadata document: 1 MiB [64 KiB, 8 MiB].
	 */
	public static final Limit SAML_METADATA_SIZE = Limit.fromAmounts("SAML metadata size", Unit.BYTES, MIB, 64 * KIB,
			8 * MIB);

	/**
	 * Identifier scopes approved for one IdP connection or read from its metadata: 2,048 [32, 2,048]. One IdP that serves
	 * many organizations can list more than a thousand.
	 */
	public static final Limit SAML_IDENTIFIER_SCOPES = Limit.fromAmounts("SAML identifier scope count", Unit.COUNT, 2_048,
			32, 2_048);

	/**
	 * An inflated Redirect-binding payload (SLO, M8b; gate 15): 64 KiB [4 KiB, 256 KiB].
	 */
	public static final Limit SAML_REDIRECT_INFLATED_SIZE = Limit.fromAmounts("Inflated Redirect-binding payload size",
			Unit.BYTES, 64 * KIB, 4 * KIB, 256 * KIB);

	/**
	 * A Redirect-binding {@code SAMLRequest} or {@code SAMLResponse} parameter before Base64 decoding (SLO, M8b;
	 * gate 15): 16 KiB [2 KiB, 64 KiB].
	 */
	public static final Limit SAML_REDIRECT_PARAMETER_SIZE = Limit.fromAmounts("Redirect-binding parameter size",
			Unit.BYTES, 16 * KIB, 2 * KIB, 64 * KIB);

	// SCIM

	/**
	 * A SCIM request body: 1 MiB [16 KiB, 10 MiB].
	 */
	public static final Limit SCIM_BODY_SIZE = Limit.fromAmounts("SCIM body size", Unit.BYTES, MIB, 16 * KIB,
			10 * MIB);

	/**
	 * Operations in one SCIM PATCH: 1,000 [1, 10,000].
	 */
	public static final Limit SCIM_PATCH_OPERATIONS = Limit.fromAmounts("SCIM PATCH operation count", Unit.COUNT,
			1_000, 1, 10_000);

	/**
	 * JSON values in one SCIM document: 100,000 [1,000, 1,000,000]. The one public JSON row (G5-4).
	 */
	public static final Limit SCIM_JSON_NODES = Limit.fromAmounts("SCIM JSON node count", Unit.COUNT, 100_000, 1_000,
			1_000_000);

	/**
	 * A SCIM filter expression: 4,096 characters [256, 65,536].
	 */
	public static final Limit SCIM_FILTER_LENGTH = Limit.fromAmounts("SCIM filter length", Unit.CHARACTERS, 4_096,
			256, 65_536);

	/**
	 * Nesting depth of a SCIM filter's syntax tree: 16 [4, 64].
	 */
	public static final Limit SCIM_FILTER_DEPTH = Limit.fromAmounts("SCIM filter depth", Unit.COUNT, 16, 4, 64);

	/**
	 * Nodes in a SCIM filter's syntax tree: 128 [8, 4,096].
	 */
	public static final Limit SCIM_FILTER_NODES = Limit.fromAmounts("SCIM filter node count", Unit.COUNT, 128, 8,
			4_096);

	/**
	 * Decoded string literal in a SCIM filter: 2,048 UTF-16 code units [1, 16,384].
	 */
	public static final Limit SCIM_FILTER_LITERAL_LENGTH = Limit.fromAmounts("SCIM filter literal length",
			Unit.CHARACTERS, 2_048, 1, 16_384);

	/**
	 * Number token in a SCIM filter: 64 characters [1, 256].
	 */
	public static final Limit SCIM_FILTER_NUMBER_LENGTH = Limit.fromAmounts("SCIM filter number length",
			Unit.CHARACTERS, 64, 1, 256);

	/**
	 * Magnitude of a SCIM filter's decimal exponent: 1,000 [0, 10,000].
	 */
	public static final Limit SCIM_FILTER_NUMBER_EXPONENT_MAGNITUDE = Limit.fromAmounts(
			"SCIM filter number exponent magnitude", Unit.COUNT, 1_000, 0, 10_000);

	/**
	 * SCIM attribute or subattribute name: a fixed 128-character cap.
	 */
	public static final Limit SCIM_ATTRIBUTE_NAME_LENGTH = Limit.fromAmounts("SCIM attribute name length",
			Unit.CHARACTERS, 128, 1, 128);

	/**
	 * Schema identifier in a SCIM attribute path: a fixed 2,048-character cap.
	 */
	public static final Limit SCIM_SCHEMA_ID_LENGTH = Limit.fromAmounts("SCIM schema identifier length",
			Unit.CHARACTERS, 2_048, 1, 2_048);

	/**
	 * Comparisons permitted by a SCIM filter policy: 32 [1, 128].
	 */
	public static final Limit SCIM_FILTER_COMPARISONS = Limit.fromAmounts("SCIM filter comparison count",
			Unit.COUNT, 32, 1, 128);

	/** SCIM raw query bytes: 32768 [1, 131072]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_RAW_QUERY_BYTES = Limit.fromAmounts("SCIM raw query bytes", Unit.BYTES, 32768, 1, 131072);

	/** SCIM query parameter count: 64 [1, 256]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_QUERY_PARAMETERS = Limit.fromAmounts("SCIM query parameter count", Unit.COUNT, 64, 1, 256);

	/** SCIM decoded parameter length: 8192 [256, 65536]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_PARAMETER_CHARACTERS = Limit.fromAmounts("SCIM decoded parameter length", Unit.CHARACTERS, 8192, 256, 65536);

	/** SCIM projection path count: 128 [1, 1024]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_PROJECTION_PATHS = Limit.fromAmounts("SCIM projection path count", Unit.COUNT, 128, 1, 1024);

	/** SCIM maximum page size: 1000 [1, 10000]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_PAGE_SIZE = Limit.fromAmounts("SCIM maximum page size", Unit.COUNT, 1000, 1, 10000);

	/** SCIM cursor length: 2048 [1, 8192]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_CURSOR_CHARACTERS = Limit.fromAmounts("SCIM cursor length", Unit.CHARACTERS, 2048, 1, 8192);

	/** SCIM conditional header bytes: 8192 [256, 32768]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_CONDITIONAL_HEADER_BYTES = Limit.fromAmounts("SCIM conditional header bytes", Unit.BYTES, 8192, 256, 32768);

	/** SCIM conditional tag count: 64 [1, 256]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_CONDITIONAL_TAGS = Limit.fromAmounts("SCIM conditional tag count", Unit.COUNT, 64, 1, 256);

	/** SCIM response header bytes: 16384 [512, 65536]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_RESPONSE_HEADER_BYTES = Limit.fromAmounts("SCIM response header bytes", Unit.BYTES, 16384, 512, 65536);

	/** SCIM prepared response bytes: 8388608 [2048, 33554432]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_RESPONSE_BYTES = Limit.fromAmounts("SCIM prepared response bytes", Unit.BYTES, 8388608, 2048, 33554432);

	/**
	 * SCIM aggregate work units: 4000000 [10000, 10000000].
	 * Cheap original-body/JSON-output byte traversal uses started 16-byte blocks;
	 * structural and semantic work remains separately charged.
	 */
	public static final Limit SCIM_WORK_UNITS = Limit.fromAmounts("SCIM aggregate work units", Unit.COUNT, 4000000, 10000, 10000000);

	/** SCIM resource type count: 32 [1, 32]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_RESOURCE_TYPES = Limit.fromAmounts("SCIM resource type count", Unit.COUNT, 32, 1, 32);

	/** SCIM schema count: 64 [1, 64]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_SCHEMAS = Limit.fromAmounts("SCIM schema count", Unit.COUNT, 64, 1, 64);

	/** SCIM schema extension count: 16 [1, 16]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_SCHEMA_EXTENSIONS = Limit.fromAmounts("SCIM schema extension count", Unit.COUNT, 16, 1, 16);

	/** SCIM effective attribute count: 1024 [1, 1024]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_ATTRIBUTE_DEFINITIONS = Limit.fromAmounts("SCIM effective attribute count", Unit.COUNT, 1024, 1, 1024);

	/** SCIM base URI length: 2048 [1, 2048]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_BASE_URI_LENGTH = Limit.fromAmounts("SCIM base URI length", Unit.CHARACTERS, 2048, 1, 2048);

	/** SCIM identifier and version length: 1024 [1, 1024]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_IDENTIFIER_LENGTH = Limit.fromAmounts("SCIM identifier and version length", Unit.CHARACTERS, 1024, 1, 1024);

	/** SCIM content type header bytes: 8192 [8192, 8192]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_CONTENT_TYPE_HEADER_BYTES = Limit.fromAmounts("SCIM content type header bytes", Unit.BYTES, 8192, 8192, 8192);

	/** SCIM default page size: 100 [1, 10000]. Approved M10 SCIM-D02. */
	public static final Limit SCIM_DEFAULT_PAGE_SIZE = Limit.fromAmounts("SCIM default page size", Unit.COUNT, 100, 1, 10000);

	/** Explicit cursor validity commitment, no default: 1 second to 24 hours. */
	public static final Limit SCIM_CURSOR_TIMEOUT = Limit.fromDurations("SCIM cursor timeout", null, Duration.ofSeconds(1), Duration.ofHours(24));

	// Pending state and sealing (D8)

	/**
	 * How long a pending authorization or authentication stays valid: 15 min [1 min, 60 min] (G5-6).
	 */
	public static final Limit PENDING_STATE_LIFETIME = Limit.fromDurations("Pending-state lifetime",
			Duration.ofMinutes(15), Duration.ofMinutes(1), Duration.ofMinutes(60));

	/** Live entries in the one-node pending-authorization store: 1,024 [16, 65,536]. */
	public static final Limit PENDING_AUTHORIZATION_STORE_ENTRIES = Limit.fromAmounts(
			"Pending-authorization store entries", Unit.COUNT, 1_024, 16, 65_536);

	/** Charged UTF-8 bytes in the one-node pending-authorization store: 4 MiB [64 KiB, 64 MiB]. */
	public static final Limit PENDING_AUTHORIZATION_STORE_BYTES = Limit.fromAmounts(
			"Pending-authorization store bytes", Unit.BYTES, 4L * 1_024 * 1_024,
			64L * 1_024, 64L * 1_024 * 1_024);

	/** UTF-8 bytes in one opaque pending record: 8 KiB [1 KiB, 64 KiB]. */
	public static final Limit PENDING_AUTHORIZATION_RECORD_BYTES = Limit.fromAmounts(
			"Pending-authorization record bytes", Unit.BYTES, 8 * 1_024, 1_024, 64 * 1_024);

	/**
	 * StateSealer's maximumSealedLength: 3,800 characters [1,024, 16,384]. Checked before any decoding.
	 */
	public static final Limit STATE_SEALER_MAXIMUM_SEALED_LENGTH = Limit.fromAmounts(
			"StateSealer maximum sealed length", Unit.CHARACTERS, 3_800, 1_024, 16_384);

	/**
	 * The lifetime argument of one {@code seal} call: no default [1 s, 400 days].
	 */
	public static final Limit SEAL_LIFETIME = Limit.fromDurations("Seal lifetime", null, Duration.ofSeconds(1),
			Duration.ofDays(400));

	// JWKS caching

	/**
	 * Minimum time between refetches triggered by an unknown {@code kid}: 30 s [1 s, 10 min].
	 */
	public static final Limit JWKS_UNKNOWN_KEY_ID_COOLDOWN = Limit.fromDurations("JWKS unknown-kid cooldown",
			Duration.ofSeconds(30), Duration.ofSeconds(1), Duration.ofMinutes(10));

	/**
	 * Shortest time a fetched key set is cached, whatever the response's cache headers say: 1 min [30 s, 1 h].
	 */
	public static final Limit JWKS_MINIMUM_TIME_TO_LIVE = Limit.fromDurations("JWKS minimum time to live",
			Duration.ofMinutes(1), Duration.ofSeconds(30), Duration.ofHours(1));

	/**
	 * Time a fetched key set is cached when the response carries neither {@code max-age} nor {@code Expires}: 10 min
	 * [30 s, 24 h] (G5-4). A malformed or conflicting {@code Cache-Control}, {@code no-store}, {@code no-cache}, or an
	 * invalid or repeated {@code Expires} gives {@link #JWKS_MINIMUM_TIME_TO_LIVE} instead.
	 */
	public static final Limit JWKS_DEFAULT_TIME_TO_LIVE = Limit.fromDurations("JWKS default time to live",
			Duration.ofMinutes(10), Duration.ofSeconds(30), Duration.ofHours(24));

	/**
	 * Longest time a fetched key set is cached, whatever the response's cache headers say: 6 h [1 min, 24 h].
	 */
	public static final Limit JWKS_MAXIMUM_TIME_TO_LIVE = Limit.fromDurations("JWKS maximum time to live",
			Duration.ofHours(6), Duration.ofMinutes(1), Duration.ofHours(24));

	/**
	 * How long an expired key set may still be served while refreshes fail: 12 h [0, 24 h]. Zero never serves a
	 * stale key set.
	 */
	public static final Limit JWKS_MAXIMUM_STALENESS = Limit.fromDurations("JWKS maximum staleness",
			Duration.ofHours(12), Duration.ZERO, Duration.ofHours(24));

	// OAuth authorization-server discovery (M3)

	/** Minimum metadata cache lifetime: 1 min [30 s, 1 h]. */
	public static final Limit DISCOVERY_MINIMUM_TIME_TO_LIVE = Limit.fromDurations(
			"Discovery minimum time to live", Duration.ofMinutes(1), Duration.ofSeconds(30), Duration.ofHours(1));

	/** Metadata cache lifetime without usable freshness headers: 10 min [30 s, 24 h]. */
	public static final Limit DISCOVERY_DEFAULT_TIME_TO_LIVE = Limit.fromDurations(
			"Discovery default time to live", Duration.ofMinutes(10), Duration.ofSeconds(30), Duration.ofHours(24));

	/** Maximum metadata cache lifetime: 6 h [1 min, 24 h]. */
	public static final Limit DISCOVERY_MAXIMUM_TIME_TO_LIVE = Limit.fromDurations(
			"Discovery maximum time to live", Duration.ofHours(6), Duration.ofMinutes(1), Duration.ofHours(24));

	/** Window for the outcome-independent two-flight discovery ceiling: 30 s [1 s, 10 min]. */
	public static final Limit DISCOVERY_COOLDOWN = Limit.fromDurations(
			"Discovery cooldown", Duration.ofSeconds(30), Duration.ofSeconds(1), Duration.ofMinutes(10));

	/**
	 * How long an expired discovery document may still be served while refetches fail: 12 h [0, 24 h]. Zero never
	 * serves an expired document.
	 */
	public static final Limit DISCOVERY_MAXIMUM_STALENESS = Limit.fromDurations("Discovery maximum staleness",
			Duration.ofHours(12), Duration.ZERO, Duration.ofHours(24));

	// Client credentials (G5-3)

	/**
	 * Cache lifetime of a client-credentials token whose response has no {@code expires_in}: 5 min [10 s, 1 h], and
	 * at most {@link #CLIENT_CREDENTIALS_MAXIMUM_CACHE_DURATION} ({@link #requireFallbackWithinMaximumCacheDuration}).
	 */
	public static final Limit CLIENT_CREDENTIALS_FALLBACK_CACHE_DURATION = Limit.fromDurations(
			"Client-credentials fallback cache duration", Duration.ofMinutes(5), Duration.ofSeconds(10),
			Duration.ofHours(1));

	/**
	 * Upper bound on the cache lifetime of a client-credentials token: 24 h [1 min, 24 h]. A longer
	 * {@code expires_in} is capped at it, and {@code build()} rejects a
	 * {@link #CLIENT_CREDENTIALS_FALLBACK_CACHE_DURATION} longer than it
	 * ({@link #requireFallbackWithinMaximumCacheDuration}).
	 */
	public static final Limit CLIENT_CREDENTIALS_MAXIMUM_CACHE_DURATION = Limit.fromDurations(
			"Client-credentials maximum cache duration", Duration.ofHours(24), Duration.ofMinutes(1),
			Duration.ofHours(24));

	/**
	 * How long before expiry a cached client-credentials token is renewed, before the lifetime / 2 bound: 60 s
	 * [0, 10 min]. Zero renews only at expiry.
	 */
	public static final Limit CLIENT_CREDENTIALS_RENEW_BEFORE = Limit.fromDurations("Client-credentials renewBefore",
			Duration.ofSeconds(60), Duration.ZERO, Duration.ofMinutes(10));

	/** OAuth client assertion lifetime: 60 s [1 s, 300 s], with exact whole seconds. */
	public static final Limit CLIENT_ASSERTION_LIFETIME = Limit.fromDurations("Client assertion lifetime",
			Duration.ofSeconds(60), Duration.ofSeconds(1), Duration.ofSeconds(300));

	/**
	 * The longest client assertion accepted from a {@code ClientAssertionProvider}, and the largest file read for one:
	 * 64 KiB, fixed. Platforms issue tokens of a few KiB, so the limit only bounds a wrong value or file.
	 */
	public static final Limit SUPPLIED_CLIENT_ASSERTION_SIZE = Limit.fromAmounts("Supplied client assertion size",
			Unit.BYTES, 64 * KIB, 64 * KIB, 64 * KIB);

	// Opt-in issuer client metadata limits.
	/** Opt-in CIMD maximum document bytes: default 5120, inclusive interval [1024, 5120]. */
	public static final Limit CIMD_MAXIMUM_DOCUMENT_BYTES = Limit.fromAmounts("CIMD maximum document bytes", Unit.BYTES, 5120, 1024, 5120);
	/** Opt-in CIMD maximum cache entries: default 128, inclusive interval [1, 4096]. */
	public static final Limit CIMD_MAXIMUM_CACHE_ENTRIES = Limit.fromAmounts("CIMD maximum cache entries", Unit.COUNT, 128, 1, 4096);
	/** Opt-in CIMD maximum freshness: default Duration.ofMinutes(5), inclusive interval [Duration.ZERO, Duration.ofHours(1)]. */
	public static final Limit CIMD_MAXIMUM_FRESHNESS = Limit.fromDurations("CIMD maximum freshness", Duration.ofMinutes(5), Duration.ZERO, Duration.ofHours(1));
	/** Opt-in CIMD maximum concurrent fetches: default 8, inclusive interval [1, 64]. */
	public static final Limit CIMD_MAXIMUM_CONCURRENT_FETCHES = Limit.fromAmounts("CIMD maximum concurrent fetches", Unit.COUNT, 8, 1, 64);
	/** Opt-in CIMD maximum resolved addresses: default 16, inclusive interval [1, 64]. */
	public static final Limit CIMD_MAXIMUM_RESOLVED_ADDRESSES = Limit.fromAmounts("CIMD maximum resolved addresses", Unit.COUNT, 16, 1, 64);
	/** Opt-in CIMD key set bytes, for a document's jwks_uri: a fixed 64 KiB cap. */
	public static final Limit CIMD_KEY_SET_BYTES = Limit.fromAmounts("CIMD key set bytes", Unit.BYTES, 65536, 65536, 65536);
	/** Opt-in CIMD cached key sets, one for each jwks_uri: a fixed cap of 128, beyond which the least recently used one is dropped. */
	public static final Limit CIMD_CACHED_KEY_SETS = Limit.fromAmounts("CIMD cached key sets", Unit.COUNT, 128, 128, 128);

	// Approved AS1 issuer rows; consumers are internal until the public server builder is wired.
	/** Issuer authorizationInteractionLifetime: default Duration.ofMinutes(15), inclusive interval [Duration.ofMinutes(1), Duration.ofHours(1)]. */
	public static final Limit AS_AUTHORIZATION_INTERACTION_LIFETIME = Limit.fromDurations("Issuer authorizationInteractionLifetime", Duration.ofMinutes(15), Duration.ofMinutes(1), Duration.ofHours(1));
	/** Issuer authorizationCodeLifetime: default Duration.ofMinutes(2), inclusive interval [Duration.ofSeconds(30), Duration.ofMinutes(10)]. */
	public static final Limit AS_AUTHORIZATION_CODE_LIFETIME = Limit.fromDurations("Issuer authorizationCodeLifetime", Duration.ofMinutes(2), Duration.ofSeconds(30), Duration.ofMinutes(10));
	/** Issuer accessTokenLifetime: default Duration.ofMinutes(5), inclusive interval [Duration.ofSeconds(30), Duration.ofMinutes(15)]. */
	public static final Limit AS_ACCESS_TOKEN_LIFETIME = Limit.fromDurations("Issuer accessTokenLifetime", Duration.ofMinutes(5), Duration.ofSeconds(30), Duration.ofMinutes(15));
	/** Issuer clientAccessTokenLifetime, for tokens that a client gets for itself: default Duration.ofMinutes(90), inclusive interval [Duration.ofMinutes(5), Duration.ofHours(6)]. */
	public static final Limit AS_CLIENT_ACCESS_TOKEN_LIFETIME = Limit.fromDurations("Issuer clientAccessTokenLifetime", Duration.ofMinutes(90), Duration.ofMinutes(5), Duration.ofHours(6));
	/** How far ahead a client assertion may expire at the issuer: a fixed cap of one hour. Clients choose shorter lifetimes themselves. */
	public static final Limit AS_CLIENT_ASSERTION_LIFETIME = Limit.fromDurations("Issuer client assertion lifetime", Duration.ofHours(1), Duration.ofHours(1), Duration.ofHours(1));
	/** How long an identity assertion may be valid, from its iat to its exp: default Duration.ofMinutes(10), inclusive interval [Duration.ofMinutes(1), Duration.ofHours(1)]. */
	public static final Limit AS_IDENTITY_ASSERTION_LIFETIME = Limit.fromDurations("Issuer identity assertion lifetime", Duration.ofMinutes(10), Duration.ofMinutes(1), Duration.ofHours(1));
	/** Identity providers whose discovery document and keys the issuer keeps: default 256, inclusive interval [1, 4096]. Beyond it the least recently used one is dropped. */
	public static final Limit AS_IDENTITY_ISSUER_CACHE_ENTRIES = Limit.fromAmounts("Issuer identity provider cache entries", Unit.COUNT, 256, 1, 4096);
	/** Active fetches from identity providers: default 8, inclusive interval [1, 64]. */
	public static final Limit AS_IDENTITY_ISSUER_CONCURRENT_FETCHES = Limit.fromAmounts("Issuer identity provider concurrent fetches", Unit.COUNT, 8, 1, 64);
	/** A discovery document or key set of an identity provider: a fixed 64 KiB cap. */
	public static final Limit AS_IDENTITY_ISSUER_RESPONSE_BYTES = Limit.fromAmounts("Issuer identity provider response bytes", Unit.BYTES, 65536, 65536, 65536);
	/** Issuer refreshTokenIdleLifetime: default Duration.ofHours(24), inclusive interval [Duration.ofMinutes(5), Duration.ofDays(7)]. */
	public static final Limit AS_REFRESH_TOKEN_IDLE_LIFETIME = Limit.fromDurations("Issuer refreshTokenIdleLifetime", Duration.ofHours(24), Duration.ofMinutes(5), Duration.ofDays(7));
	/** Issuer refreshTokenAbsoluteLifetime: default Duration.ofDays(7), inclusive interval [Duration.ofHours(1), Duration.ofDays(30)]. */
	public static final Limit AS_REFRESH_TOKEN_ABSOLUTE_LIFETIME = Limit.fromDurations("Issuer refreshTokenAbsoluteLifetime", Duration.ofDays(7), Duration.ofHours(1), Duration.ofDays(30));
	/** Issuer refreshTokenGracePeriod: default Duration.ofSeconds(30), inclusive interval [Duration.ZERO (off), Duration.ofSeconds(60)]. */
	public static final Limit AS_REFRESH_TOKEN_GRACE_PERIOD = Limit.fromDurations("Issuer refreshTokenGracePeriod", Duration.ofSeconds(30), Duration.ZERO, Duration.ofSeconds(60));
	/** Issuer clockSkew: default Duration.ofSeconds(30), inclusive interval [Duration.ZERO, Duration.ofSeconds(60)]. */
	public static final Limit AS_CLOCK_SKEW = Limit.fromDurations("Issuer clockSkew", Duration.ofSeconds(30), Duration.ZERO, Duration.ofSeconds(60));
	/** Issuer totalDeadline: default Duration.ofSeconds(10), inclusive interval [Duration.ofSeconds(1), Duration.ofSeconds(60)]. */
	public static final Limit AS_TOTAL_DEADLINE = Limit.fromDurations("Issuer totalDeadline", Duration.ofSeconds(10), Duration.ofSeconds(1), Duration.ofSeconds(60));
	/** Issuer requestTimeout: default Duration.ofSeconds(5), inclusive interval [Duration.ofSeconds(1), Duration.ofSeconds(30)]. */
	public static final Limit AS_REQUEST_TIMEOUT = Limit.fromDurations("Issuer requestTimeout", Duration.ofSeconds(5), Duration.ofSeconds(1), Duration.ofSeconds(30));
	/** Issuer publicMetadataHttpCacheMaxAge: default Duration.ofSeconds(60), inclusive interval [Duration.ZERO, Duration.ofMinutes(5)]. */
	public static final Limit AS_PUBLIC_METADATA_HTTP_CACHE_MAX_AGE = Limit.fromDurations("Issuer publicMetadataHttpCacheMaxAge", Duration.ofSeconds(60), Duration.ZERO, Duration.ofMinutes(5));
	/** Issuer maximumRequestBodyBytes: default 16384, inclusive interval [1024, 65536]. */
	public static final Limit AS_MAXIMUM_REQUEST_BODY_BYTES = Limit.fromAmounts("Issuer maximumRequestBodyBytes", Unit.BYTES, 16384, 1024, 65536);
	/** Issuer maximumRawQueryLength: default 16384, inclusive interval [1024, 65536]. */
	public static final Limit AS_MAXIMUM_RAW_QUERY_LENGTH = Limit.fromAmounts("Issuer maximumRawQueryLength", Unit.CHARACTERS, 16384, 1024, 65536);
	/** Issuer maximumHeaderBytes: default 16384, inclusive interval [1024, 65536]. */
	public static final Limit AS_MAXIMUM_HEADER_BYTES = Limit.fromAmounts("Issuer maximumHeaderBytes", Unit.BYTES, 16384, 1024, 65536);
	/** Issuer maximumResponseBodyBytes: default 32768, inclusive interval [4096, 131072]. */
	public static final Limit AS_MAXIMUM_RESPONSE_BODY_BYTES = Limit.fromAmounts("Issuer maximumResponseBodyBytes", Unit.BYTES, 32768, 4096, 131072);
	/** Issuer maximumStoreRecordBytes: default 3800, inclusive interval [1024, 16384]. */
	public static final Limit AS_MAXIMUM_STORE_RECORD_BYTES = Limit.fromAmounts("Issuer maximumStoreRecordBytes", Unit.BYTES, 3800, 1024, 16384);
	/** Issuer maximumStoreCommitAttempts: default 3, inclusive interval [1, 8]. */
	public static final Limit AS_MAXIMUM_STORE_COMMIT_ATTEMPTS = Limit.fromAmounts("Issuer maximumStoreCommitAttempts", Unit.COUNT, 3, 1, 8);
	/** Issuer maximumResources: default 64, inclusive interval [1, 1024]. */
	public static final Limit AS_MAXIMUM_RESOURCES = Limit.fromAmounts("Issuer maximumResources", Unit.COUNT, 64, 1, 1024);
	/** Issuer maximumRedirectUris: default 32, inclusive interval [1, 64]. */
	public static final Limit AS_MAXIMUM_REDIRECT_URIS = Limit.fromAmounts("Issuer maximumRedirectUris", Unit.COUNT, 32, 1, 64);
	/** Issuer maximumScopesPerResource: default 32, inclusive interval [1, 128]. */
	public static final Limit AS_MAXIMUM_SCOPES_PER_RESOURCE = Limit.fromAmounts("Issuer maximumScopesPerResource", Unit.COUNT, 32, 1, 128);
	/** Issuer maximumScopeLength: default 128, inclusive interval [1, 128]. */
	public static final Limit AS_MAXIMUM_SCOPE_LENGTH = Limit.fromAmounts("Issuer maximumScopeLength", Unit.CHARACTERS, 128, 1, 128);
	/** Issuer maximumStateLength: default 1024, inclusive interval [128, 4096]. */
	public static final Limit AS_MAXIMUM_STATE_LENGTH = Limit.fromAmounts("Issuer maximumStateLength", Unit.CHARACTERS, 1024, 128, 4096);
	/** Issuer maximumClientIdLength: default 2048, inclusive interval [256, 4096]. */
	public static final Limit AS_MAXIMUM_CLIENT_ID_LENGTH = Limit.fromAmounts("Issuer maximumClientIdLength", Unit.CHARACTERS, 2048, 256, 4096);
	/** Issuer maximumSubjectLength: default 255, inclusive interval [16, 1024]. */
	public static final Limit AS_MAXIMUM_SUBJECT_LENGTH = Limit.fromAmounts("Issuer maximumSubjectLength", Unit.CHARACTERS, 255, 16, 1024);

	// Importing authenticator-app secrets

	/** Bytes in an imported TOTP secret: at least 16, or 10 where the application allows a short one, at most 64. */
	public static final Limit TOTP_IMPORTED_SECRET_BYTES = Limit.fromAmounts("Imported TOTP secret bytes", Unit.BYTES, 16, 10, 64);
	/** Characters in the Base32 text of an imported TOTP secret: 256 [16, 256]. */
	public static final Limit TOTP_IMPORTED_SECRET_CHARACTERS = Limit.fromAmounts("Imported TOTP secret characters", Unit.CHARACTERS, 256, 16, 256);

	// Passkeys

	/** Age of a sealed passkey sign-in that waits for another factor, counted from the sign-in: fixed at 10 min. */
	public static final Limit WEBAUTHN_SEALED_SIGN_IN_AGE = Limit.fromDurations("WebAuthn sealed sign-in age", Duration.ofMinutes(10), Duration.ofMinutes(10), Duration.ofMinutes(10));

	private static final List<Limit> ALL = List.of(
			HTTP_RESPONSE_BODY_SIZE,
			JWKS_RESPONSE_BODY_SIZE,
			JWKS_KEY_COUNT,
			HTTP_ERROR_BODY_SIZE,
			REQUEST_TIMEOUT,
			TOTAL_DEADLINE,
			COMPACT_JWT_SIZE,
			JOSE_CLOCK_SKEW,
			ID_TOKEN_MAXIMUM_AGE,
			JSON_DEPTH_PROTOCOL,
			JSON_DEPTH_SCIM,
			JSON_NODES,
			JSON_STRING_LENGTH,
			JSON_NUMBER_LENGTH,
			JSON_NUMBER_EXPONENT_MAGNITUDE,
			AUTHORIZATION_RESPONSE_PARAMETER_SIZE,
			AUTHORIZATION_RESPONSE_QUERY_SIZE,
			BEARER_CREDENTIAL_SIZE,
			BEARER_CHALLENGE_SIZE,
			RESOURCE_CHALLENGE_FIELDS,
			RESOURCE_CHALLENGES,
			RESOURCE_CHALLENGE_PARAMETERS,
			DPOP_NONCE_BYTES,
			DPOP_NONCE_ORIGINS,
			STEP_UP_ACR_VALUES,
			DPOP_PROOF_SIZE,
			DPOP_PROOF_WINDOW,
			DPOP_REPLAY_CACHE_ENTRIES,
			SAML_RESPONSE_DECODED_SIZE,
			XML_DEPTH,
			XML_ATTRIBUTES_PER_ELEMENT,
			XML_ELEMENTS,
			XML_NAME_LENGTH,
			SAML_METADATA_SIZE,
			SAML_IDENTIFIER_SCOPES,
			SAML_REDIRECT_INFLATED_SIZE,
			SAML_REDIRECT_PARAMETER_SIZE,
			SCIM_BODY_SIZE,
			SCIM_PATCH_OPERATIONS,
			SCIM_JSON_NODES,
			SCIM_FILTER_LENGTH,
			SCIM_FILTER_DEPTH,
			SCIM_FILTER_NODES,
			SCIM_FILTER_LITERAL_LENGTH,
			SCIM_FILTER_NUMBER_LENGTH,
			SCIM_FILTER_NUMBER_EXPONENT_MAGNITUDE,
			SCIM_ATTRIBUTE_NAME_LENGTH,
			SCIM_SCHEMA_ID_LENGTH,
			SCIM_FILTER_COMPARISONS,
			SCIM_RAW_QUERY_BYTES,
			SCIM_QUERY_PARAMETERS,
			SCIM_PARAMETER_CHARACTERS,
			SCIM_PROJECTION_PATHS,
			SCIM_PAGE_SIZE,
			SCIM_CURSOR_CHARACTERS,
			SCIM_CONDITIONAL_HEADER_BYTES,
			SCIM_CONDITIONAL_TAGS,
			SCIM_RESPONSE_HEADER_BYTES,
			SCIM_RESPONSE_BYTES,
			SCIM_WORK_UNITS,
			SCIM_RESOURCE_TYPES,
			SCIM_SCHEMAS,
			SCIM_SCHEMA_EXTENSIONS,
			SCIM_ATTRIBUTE_DEFINITIONS,
			SCIM_BASE_URI_LENGTH,
			SCIM_IDENTIFIER_LENGTH,
			SCIM_CONTENT_TYPE_HEADER_BYTES,
			SCIM_DEFAULT_PAGE_SIZE,
			SCIM_CURSOR_TIMEOUT,
			PENDING_STATE_LIFETIME,
			PENDING_AUTHORIZATION_STORE_ENTRIES,
			PENDING_AUTHORIZATION_STORE_BYTES,
			PENDING_AUTHORIZATION_RECORD_BYTES,
			STATE_SEALER_MAXIMUM_SEALED_LENGTH,
			SEAL_LIFETIME,
			JWKS_UNKNOWN_KEY_ID_COOLDOWN,
			JWKS_MINIMUM_TIME_TO_LIVE,
			JWKS_DEFAULT_TIME_TO_LIVE,
			JWKS_MAXIMUM_TIME_TO_LIVE,
			JWKS_MAXIMUM_STALENESS,
			DISCOVERY_MINIMUM_TIME_TO_LIVE,
			DISCOVERY_DEFAULT_TIME_TO_LIVE,
			DISCOVERY_MAXIMUM_TIME_TO_LIVE,
			DISCOVERY_COOLDOWN,
			DISCOVERY_MAXIMUM_STALENESS,
			CLIENT_CREDENTIALS_FALLBACK_CACHE_DURATION,
			CLIENT_CREDENTIALS_MAXIMUM_CACHE_DURATION,
			CLIENT_CREDENTIALS_RENEW_BEFORE,
			CLIENT_ASSERTION_LIFETIME, SUPPLIED_CLIENT_ASSERTION_SIZE, CIMD_MAXIMUM_DOCUMENT_BYTES, CIMD_MAXIMUM_CACHE_ENTRIES, CIMD_MAXIMUM_FRESHNESS, CIMD_MAXIMUM_CONCURRENT_FETCHES, CIMD_MAXIMUM_RESOLVED_ADDRESSES, CIMD_KEY_SET_BYTES, CIMD_CACHED_KEY_SETS,
			AS_AUTHORIZATION_INTERACTION_LIFETIME,
			AS_AUTHORIZATION_CODE_LIFETIME,
			AS_ACCESS_TOKEN_LIFETIME,
			AS_CLIENT_ACCESS_TOKEN_LIFETIME,
			AS_CLIENT_ASSERTION_LIFETIME,
			AS_IDENTITY_ASSERTION_LIFETIME,
			AS_IDENTITY_ISSUER_CACHE_ENTRIES,
			AS_IDENTITY_ISSUER_CONCURRENT_FETCHES,
			AS_IDENTITY_ISSUER_RESPONSE_BYTES,
			AS_REFRESH_TOKEN_IDLE_LIFETIME,
			AS_REFRESH_TOKEN_ABSOLUTE_LIFETIME,
			AS_REFRESH_TOKEN_GRACE_PERIOD,
			AS_CLOCK_SKEW,
			AS_TOTAL_DEADLINE,
			AS_REQUEST_TIMEOUT,
			AS_PUBLIC_METADATA_HTTP_CACHE_MAX_AGE,
			AS_MAXIMUM_REQUEST_BODY_BYTES,
			AS_MAXIMUM_RAW_QUERY_LENGTH,
			AS_MAXIMUM_HEADER_BYTES,
			AS_MAXIMUM_RESPONSE_BODY_BYTES,
			AS_MAXIMUM_STORE_RECORD_BYTES,
			AS_MAXIMUM_STORE_COMMIT_ATTEMPTS,
			AS_MAXIMUM_RESOURCES,
			AS_MAXIMUM_REDIRECT_URIS,
			AS_MAXIMUM_SCOPES_PER_RESOURCE,
			AS_MAXIMUM_SCOPE_LENGTH,
			AS_MAXIMUM_STATE_LENGTH,
			AS_MAXIMUM_CLIENT_ID_LENGTH,
			AS_MAXIMUM_SUBJECT_LENGTH,
			TOTP_IMPORTED_SECRET_BYTES,
			TOTP_IMPORTED_SECRET_CHARACTERS,
			WEBAUTHN_SEALED_SIGN_IN_AGE);

	private Limits() {
		// Constants and static helpers only.
	}

	/**
	 * Returns every row, in registry order.
	 *
	 * @return an unmodifiable list of every row
	 */
	@NonNull
	public static List<@NonNull Limit> all() {
		return ALL;
	}

	/**
	 * Checks that the per-request timeout does not exceed the total deadline. Call it after each value's own check.
	 *
	 * @param requestTimeout the per-request timeout setting
	 * @param totalDeadline  the total deadline setting
	 * @throws IllegalArgumentException if {@code requestTimeout > totalDeadline}
	 */
	public static void requireRequestTimeoutWithinTotalDeadline(@NonNull Duration requestTimeout,
																															@NonNull Duration totalDeadline) {
		requireNonNull(requestTimeout);
		requireNonNull(totalDeadline);

		if (requestTimeout.compareTo(totalDeadline) > 0)
			throw new IllegalArgumentException("Request timeout must not exceed the total deadline.");
	}

	/**
	 * Checks that the JWKS time-to-live settings are ordered. Call it after each value's own check.
	 *
	 * @param minimumTimeToLive the minimum TTL setting
	 * @param defaultTimeToLive the default TTL setting
	 * @param maximumTimeToLive the maximum TTL setting
	 * @throws IllegalArgumentException unless {@code minimum <= default <= maximum}
	 */
	public static void requireJwksTimeToLiveOrder(@NonNull Duration minimumTimeToLive,
																								@NonNull Duration defaultTimeToLive,
																								@NonNull Duration maximumTimeToLive) {
		requireNonNull(minimumTimeToLive);
		requireNonNull(defaultTimeToLive);
		requireNonNull(maximumTimeToLive);

		if (minimumTimeToLive.compareTo(defaultTimeToLive) > 0 || defaultTimeToLive.compareTo(maximumTimeToLive) > 0)
			throw new IllegalArgumentException("JWKS time to live must satisfy minimum <= default <= maximum.");
	}

	/**
	 * Checks that the JWKS unknown-kid cooldown is no longer than the minimum TTL. The cooldown is also the window of
	 * the limit of two key-set requests of any kind; with it no longer than the minimum TTL, every successful fetch
	 * leaves a key set fresh for at least one cooldown, so that limit holds back no refresh after expiry unless fetches
	 * were cut short. Call it after each value's own check.
	 *
	 * @param unknownKeyIdCooldown the unknown-kid cooldown setting
	 * @param minimumTimeToLive    the minimum TTL setting
	 * @throws IllegalArgumentException if {@code unknownKeyIdCooldown > minimumTimeToLive}
	 */
	public static void requireJwksCooldownWithinMinimumTimeToLive(@NonNull Duration unknownKeyIdCooldown,
																												@NonNull Duration minimumTimeToLive) {
		requireNonNull(unknownKeyIdCooldown);
		requireNonNull(minimumTimeToLive);

		if (unknownKeyIdCooldown.compareTo(minimumTimeToLive) > 0)
			throw new IllegalArgumentException("JWKS unknown-kid cooldown must not exceed the JWKS minimum time to live.");
	}

	/**
	 * Checks the discovery cache lifetime order and its two-attempt cooldown window.
	 *
	 * @param minimumTimeToLive the minimum cache lifetime
	 * @param defaultTimeToLive the fallback cache lifetime
	 * @param maximumTimeToLive the maximum cache lifetime
	 * @param cooldown the discovery attempt window
	 * @throws IllegalArgumentException unless minimum is at most default and maximum, and cooldown is at most minimum
	 */
	public static void requireDiscoveryTimeToLiveOrder(@NonNull Duration minimumTimeToLive,
			@NonNull Duration defaultTimeToLive, @NonNull Duration maximumTimeToLive,
			@NonNull Duration cooldown) {
		requireNonNull(minimumTimeToLive);
		requireNonNull(defaultTimeToLive);
		requireNonNull(maximumTimeToLive);
		requireNonNull(cooldown);
		if (minimumTimeToLive.compareTo(defaultTimeToLive) > 0
				|| defaultTimeToLive.compareTo(maximumTimeToLive) > 0)
			throw new IllegalArgumentException("Discovery time to live must satisfy minimum <= default <= maximum.");
		if (cooldown.compareTo(minimumTimeToLive) > 0)
			throw new IllegalArgumentException("Discovery cooldown must not exceed minimum time to live.");
	}

	/**
	 * Checks that renewBefore is shorter than the maximum cache duration. Call it after each value's own check.
	 *
	 * @param renewBefore          the renewBefore setting
	 * @param maximumCacheDuration the maximumCacheDuration setting
	 * @throws IllegalArgumentException unless {@code renewBefore < maximumCacheDuration}
	 */
	public static void requireRenewBeforeBelowMaximumCacheDuration(@NonNull Duration renewBefore,
																																 @NonNull Duration maximumCacheDuration) {
		requireNonNull(renewBefore);
		requireNonNull(maximumCacheDuration);

		if (renewBefore.compareTo(maximumCacheDuration) >= 0)
			throw new IllegalArgumentException("Client-credentials renewBefore must be shorter than the maximum cache "
					+ "duration.");
	}

	/**
	 * Checks that the fallback cache duration does not exceed the maximum cache duration, so a token without
	 * {@code expires_in} is never cached longer than the maximum. Call it after each value's own check.
	 *
	 * @param fallbackCacheDuration the fallbackCacheDuration setting
	 * @param maximumCacheDuration  the maximumCacheDuration setting
	 * @throws IllegalArgumentException if {@code fallbackCacheDuration > maximumCacheDuration}
	 */
	public static void requireFallbackWithinMaximumCacheDuration(@NonNull Duration fallbackCacheDuration,
																															 @NonNull Duration maximumCacheDuration) {
		requireNonNull(fallbackCacheDuration);
		requireNonNull(maximumCacheDuration);

		if (fallbackCacheDuration.compareTo(maximumCacheDuration) > 0)
			throw new IllegalArgumentException("Client-credentials fallback cache duration must not exceed the maximum "
					+ "cache duration.");
	}

	/**
	 * Returns how long a client-credentials token is cached: its {@code expires_in} capped at the maximum cache
	 * duration, or the fallback cache duration when the response has no {@code expires_in}. {@code build()} has
	 * already checked the fallback against the maximum ({@link #requireFallbackWithinMaximumCacheDuration}), so the
	 * result never exceeds the maximum cache duration.
	 *
	 * @param expiresIn            the token response's {@code expires_in}, already validated as non-negative, or
	 *                             {@code null} if absent
	 * @param fallbackCacheDuration the fallbackCacheDuration setting
	 * @param maximumCacheDuration  the maximumCacheDuration setting
	 * @return the token's cache lifetime
	 * @throws IllegalArgumentException if {@code expiresIn} is negative
	 */
	@NonNull
	public static Duration clientCredentialsCacheLifetime(@Nullable Duration expiresIn,
																												@NonNull Duration fallbackCacheDuration,
																												@NonNull Duration maximumCacheDuration) {
		requireNonNull(fallbackCacheDuration);
		requireNonNull(maximumCacheDuration);

		if (expiresIn == null)
			return fallbackCacheDuration;

		if (expiresIn.isNegative())
			throw new IllegalArgumentException("A token lifetime must not be negative.");

		return expiresIn.compareTo(maximumCacheDuration) > 0 ? maximumCacheDuration : expiresIn;
	}

	/**
	 * Returns how long before its expiry a cached client-credentials token is renewed: min(renewBefore,
	 * lifetime / 2).
	 *
	 * @param renewBefore   the renewBefore setting
	 * @param tokenLifetime the token's cache lifetime ({@link #clientCredentialsCacheLifetime})
	 * @return the renewal lead time; never longer than half the token's lifetime
	 * @throws IllegalArgumentException if either argument is negative
	 */
	@NonNull
	public static Duration clientCredentialsRenewalLeadTime(@NonNull Duration renewBefore,
																												 @NonNull Duration tokenLifetime) {
		requireNonNull(renewBefore);
		requireNonNull(tokenLifetime);

		if (renewBefore.isNegative() || tokenLifetime.isNegative())
			throw new IllegalArgumentException("Durations must not be negative.");

		Duration halfLifetime = tokenLifetime.dividedBy(2);
		return renewBefore.compareTo(halfLifetime) < 0 ? renewBefore : halfLifetime;
	}
}
