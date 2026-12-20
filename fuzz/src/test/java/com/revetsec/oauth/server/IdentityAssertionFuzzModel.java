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
package com.revetsec.oauth.server;

import com.revetsec.M6FuzzOracle;
import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import static org.junit.jupiter.api.Assertions.*;

/**
 * An input is three control characters and a claims document: the token type, what the application trusts, and who signed. The
 * character 0 selects the valid form of each, so a seed can be read as text. The oracle has its own signer and its own
 * reading of every claim.
 */
final class IdentityAssertionFuzzModel {
	private static final @NonNull String SERVER = "https://issuer.example", PROVIDER = "https://idp.example/acme", CLIENT = "client";
	private static final @NonNull Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	private static final long SKEW_SECONDS = 30, LONGEST_SECONDS = 600;
	private static final @NonNull BigDecimal YEAR_10000 = BigDecimal.valueOf(253402300800L), YEAR_MINUS_9999 = BigDecimal.valueOf(-377705116800L);
	private static final @NonNull List<@NonNull String> TYPES = List.of("oauth-id-jag+jwt", "application/oauth-id-jag+jwt", "OAuth-ID-JAG+JWT", "JWT", "at+jwt", "client-authentication+jwt", "", "oauth-id-jag");
	private static final @NonNull StaticJwksSource KEYS = keys();

	private IdentityAssertionFuzzModel() { }

	static void run(byte @NonNull [] input) throws Exception {
		int type = M6FuzzOracle.choice(input, 0, 8), trust = M6FuzzOracle.choice(input, 1, 4), signer = M6FuzzOracle.choice(input, 2, 4);
		byte[] payload = Arrays.copyOfRange(input, Math.min(3, input.length), Math.min(input.length, 4099));
		String tenant = (trust & 1) == 0 ? null : "acme", workspace = (trust & 2) == 0 ? null : "workspace";
		List<String> asked = new ArrayList<>();
		OAuthIdentityAssertionAuthorizer authorizer = new OAuthIdentityAssertionAuthorizer() {
			@Override public @NonNull Optional<@NonNull OAuthIdentityAssertionIssuer> findIssuer(@NonNull OAuthIdentityAssertionIssuerHint hint, @NonNull Duration remaining) {
				asked.add(hint.getIssuer());
				// A careless lookup. The issuer that the application stored has to keep every other one out.
				return hint.getIssuer().startsWith("https://idp.example/") ? Optional.of(OAuthIdentityAssertionIssuer.withIssuer(PROVIDER).connectionId("connection").tenant(tenant).audienceTenant(workspace).jwksSource(KEYS).build()) : Optional.empty();
			}
			@Override public @NonNull OAuthAuthorizationDecision authorizeIdentityAssertion(@NonNull OAuthIdentityAssertionContext context, @NonNull Duration remaining) { throw new AssertionError("reading an assertion decides nothing"); }
		};
		OAuthIdentityAssertionPolicy policy = OAuthIdentityAssertionPolicy.withAuthorizer(authorizer).build();
		Clock clock = Clock.fixed(NOW, ZoneOffset.UTC); Duration limit = Duration.ofMinutes(5);
		OAuthIdentityAssertionVerifier verifier = new OAuthIdentityAssertionVerifier(SERVER, policy, Duration.ofSeconds(SKEW_SECONDS), clock,
			new OAuthIdentityIssuerKeys(policy, OutboundUriPolicy.publicAddressesOnlyInstance(), clock, limit, limit, null));

		JsonObject claims = document(payload);
		boolean forThisRequest = claims != null && forThisRequest(claims);
		OAuthIdentityAssertionVerifier.Verified verified;
		try { verified = verifier.verify(compact(type, signer, payload), CLIENT, Deadline.fromNow(limit)); }
		catch (OAuthServerAdmissionFailure refused) {
			OAuthServerAdmissionFailure.AssertionRejection why = refused.assertion(); assertNotNull(why);
			assertEquals(OAuthServerObserver.AssertionKind.IDENTITY_ASSERTION, why.kind()); assertEquals(OAuthServerAdmissionFailure.Reason.INVALID_GRANT, refused.reason());
			if (asked.isEmpty()) assertNotEquals(OAuthServerObserver.AssertionRejectionReason.ISSUER_NOT_TRUSTED, why.reason());
			else assertTrue(forThisRequest, "the application is asked only about an assertion that is right by itself");
			assertFalse(type < 3 && signer == 0 && forThisRequest && trusted(claims, tenant, workspace), "refused a good assertion: " + why.reason());
			return;
		}
		assertTrue(type < 3, "token type"); assertEquals(0, signer, "signature"); assertTrue(forThisRequest, "claims"); assertNotNull(claims); assertTrue(trusted(claims, tenant, workspace), "trust");
		assertEquals(List.of(PROVIDER), asked);
		OAuthIdentityAssertionContext context = verified.context(CLIENT, "https://resource.example/mcp", Set.of("read"), "grant");
		assertEquals(List.of("connection", PROVIDER, text(claims, "sub"), CLIENT), List.of(context.getConnectionId(), context.getIssuer(), context.getSubject(), context.getClientId()));
		assertEquals(tenant, context.getTenant().orElse(null)); assertEquals(workspace, context.getAudienceTenant().orElse(null));
		assertEquals(claims.getMembers().get("email") instanceof JsonString email ? email.getValue() : null, context.getEmail().orElse(null));
		assertEquals(claims.getMembers().get("scope") instanceof JsonString scope ? scope.getValue() : null, verified.scope());
		assertEquals(claims.getMembers().containsKey("resource") ? Set.copyOf(texts(claims.getMembers().get("resource"))) : null, verified.resources());
		assertEquals(use(tenant == null ? "" : tenant, text(claims, "jti")), verified.oneUse().id());
		assertTrue(nanos(verified.oneUse().expires()).compareTo(date(claims, "exp").add(BigDecimal.valueOf(SKEW_SECONDS).movePointRight(9))) >= 0, "the mark outlives the assertion");
		for (String personal : List.of(context.toString(), verified.toString())) assertFalse(personal.contains(PROVIDER));
	}

	/** Everything that the assertion says about itself, without a question of trust. */
	private static boolean forThisRequest(@NonNull JsonObject claims) {
		Map<String, JsonValue> members = claims.getMembers();
		for (String name : List.of("iss", "sub", "jti")) if (!(members.get(name) instanceof JsonString value) || value.getValue().isEmpty()) return false;
		for (String name : List.of("tenant", "aud_tenant")) if (members.containsKey(name) && !(members.get(name) instanceof JsonString value && !value.getValue().isEmpty())) return false;
		if (members.containsKey("scope") && !(members.get("scope") instanceof JsonString)) return false;
		if (members.containsKey("cnf") || members.containsKey("authorization_details")) return false;
		if (!(members.get("client_id") instanceof JsonString client) || !client.getValue().equals(CLIENT)) return false;
		if (!List.of(SERVER).equals(texts(members.get("aud")))) return false;
		List<String> resources = texts(members.get("resource"));
		if (members.containsKey("resource") && (resources == null || resources.isEmpty())) return false;
		BigDecimal issued = date(claims, "iat"), expires = date(claims, "exp"), from = date(claims, "nbf"), now = nanos(NOW), skew = BigDecimal.valueOf(SKEW_SECONDS).movePointRight(9);
		if (issued == null || expires == null || members.containsKey("nbf") && from == null) return false;
		return issued.compareTo(now.add(skew)) <= 0 && now.compareTo(expires.add(skew)) < 0 && expires.subtract(issued).compareTo(BigDecimal.valueOf(LONGEST_SECONDS).movePointRight(9)) <= 0
			&& (from == null || from.subtract(skew).compareTo(now) <= 0);
	}
	private static boolean trusted(@NonNull JsonObject claims, @Nullable String tenant, @Nullable String workspace) {
		return PROVIDER.equals(text(claims, "iss")) && Objects.equals(tenant, text(claims, "tenant")) && Objects.equals(workspace, text(claims, "aud_tenant"));
	}
	private static @Nullable String text(@NonNull JsonObject claims, @NonNull String name) { return claims.getMembers().get(name) instanceof JsonString value ? value.getValue() : null; }
	/** One text or a list of texts. Null for anything else. */
	private static @Nullable List<@NonNull String> texts(@Nullable JsonValue value) {
		if (value instanceof JsonString one) return List.of(one.getValue());
		if (!(value instanceof JsonArray array)) return null;
		List<String> result = new ArrayList<>();
		for (JsonValue element : array.getElements()) { if (!(element instanceof JsonString item)) return null; result.add(item.getValue()); }
		return result;
	}
	/** Nanoseconds since 1970, rounded down. Null unless it is a number of seconds between the years -9999 and 9999. */
	private static @Nullable BigDecimal date(@NonNull JsonObject claims, @NonNull String name) {
		if (!(claims.getMembers().get(name) instanceof JsonNumber number)) return null;
		BigDecimal seconds = number.getValue();
		if (seconds.compareTo(YEAR_MINUS_9999) < 0 || seconds.compareTo(YEAR_10000) >= 0) return null;
		if (seconds.abs().compareTo(new BigDecimal("1E-9")) < 0) return seconds.signum() < 0 ? BigDecimal.ONE.negate() : BigDecimal.ZERO;
		return seconds.movePointRight(9).setScale(0, RoundingMode.FLOOR);
	}
	private static @NonNull BigDecimal nanos(@NonNull Instant instant) { return BigDecimal.valueOf(instant.getEpochSecond()).movePointRight(9).add(BigDecimal.valueOf(instant.getNano())); }
	private static @Nullable JsonObject document(byte @NonNull [] payload) {
		try { return JsonCodec.parse(payload, JsonLimits.jose(8192)) instanceof JsonObject object ? object : null; } catch (JsonParseException failure) { return null; }
	}
	/** The address of the one-use mark: each part follows its own length. */
	private static @NonNull String use(@NonNull String tenant, @Nullable String id) throws Exception {
		ByteArrayOutputStream parts = new ByteArrayOutputStream(); DataOutputStream out = new DataOutputStream(parts);
		for (String part : Arrays.asList("revetsec/as-one-use/v1:identity_assertion", PROVIDER, tenant, id)) { assertNotNull(part); byte[] bytes = part.getBytes(StandardCharsets.UTF_8); out.writeInt(bytes.length); out.write(bytes); }
		return M6FuzzOracle.encode(MessageDigest.getInstance("SHA-256").digest(parts.toByteArray()));
	}
	private static @NonNull String compact(int type, int signer, byte @NonNull [] payload) throws Exception {
		String header = "{\"alg\":\"" + (signer == 2 ? "RS384" : "RS256") + "\",\"kid\":\"key\"" + (TYPES.get(type).isEmpty() ? "" : ",\"typ\":\"" + TYPES.get(type) + "\"") + "}";
		String signed = M6FuzzOracle.encode(header.getBytes(StandardCharsets.UTF_8)) + "." + M6FuzzOracle.encode(payload);
		PrivateKey key = (signer == 1 ? M6FuzzOracle.OTHER : M6FuzzOracle.KEY).getPrivate();
		Signature signature = M6FuzzOracle.engine(signer == 2 ? JwsAlgorithm.RS384 : JwsAlgorithm.RS256); signature.initSign(key); signature.update(signed.getBytes(StandardCharsets.US_ASCII));
		byte[] bytes = signature.sign(); if (signer == 3) bytes[0] ^= 1;
		return signed + "." + M6FuzzOracle.encode(bytes);
	}
	private static @NonNull StaticJwksSource keys() {
		if (Jwks.fromJsonResult(M6FuzzOracle.jwks(null, JwsAlgorithm.RS256)) instanceof JwksParseResult.Succeeded parsed) return StaticJwksSource.fromJwks(parsed.getJwks());
		throw new AssertionError("The test keys are unusable.");
	}
}
