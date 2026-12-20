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

package com.revetsec.oauth;

import com.revetsec.M6FuzzOracle;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonFuzzSupport;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.json.JsonValue;
import java.math.BigDecimal;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import javax.annotation.concurrent.ThreadSafe;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The rules of {@link WorkloadIdentityFuzzTests}, restated over the JSON model. The inputs are synthetic and unsigned.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@ThreadSafe
final class WorkloadIdentityFuzzModel {
	private static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
	private static final String ISSUER = "https://issuer.example";
	private static final String AUDIENCE = "api://workload";
	private static final String ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";
	private static final String HEADER = M6FuzzOracle.encode("{\"alg\":\"RS256\",\"kid\":\"platform\"}".getBytes(StandardCharsets.US_ASCII));

	private WorkloadIdentityFuzzModel() { }

	static void suppliedAssertion(byte @NonNull [] input) throws Exception {
		byte[] rest = tail(input);
		boolean wrapped = M6FuzzOracle.choice(input, 0, 2) == 0;
		String value = wrapped ? HEADER + "." + M6FuzzOracle.encode(rest) + ".c2ln" : new String(rest, StandardCharsets.ISO_8859_1);
		AtomicInteger calls = new AtomicInteger();
		ClientAuthentication authentication = ClientAuthentication.fromClientAssertion(budget -> {
			calls.incrementAndGet();
			return value;
		}, AUDIENCE);
		ResourceServerMetadata target = new ResourceServerMetadata(ISSUER, URI.create(ISSUER + "/token"), Set.of("private_key_jwt"),
				Set.of("ES512"), URI.create(ISSUER + "/token"));
		OAuthClient client = OAuthClient.withIssuer(ISSUER).clientId("client").clientAuthentication(authentication).clock(CLOCK).build();
		Deadline deadline = Deadline.fromNow(Duration.ofSeconds(30));
		try {
			SuppliedClientAssertion assertion = SuppliedClientAssertion.prepare(authentication, target, OAuthEndpoint.TOKEN,
					client.resourceSettings(), deadline);
			assertEquals(value, assertion.value());
			JsonObject claims = M6FuzzOracle.object(new String(M6FuzzOracle.decode(value.split("\\.")[1]), StandardCharsets.UTF_8));
			assertTrue(namesOnlyTheAudience(claims));
			BigDecimal expires = ((JsonNumber) claims.find("exp").orElseThrow()).getValue();
			assertTrue(expires.compareTo(BigDecimal.valueOf(NOW.getEpochSecond())) > 0);
			Clock expired = Clock.fixed(assertion.expires(), ZoneOffset.UTC);
			assertEquals(OAuthException.Reason.CLIENT_ASSERTION_EXPIRED, assertThrows(OAuthConfigurationException.class,
					() -> ClientAssertionPreparation.checkReady(assertion, expired, deadline)).getReason());
			assertEquals("SuppliedClientAssertion{assertion=<redacted>}", assertion.toString());
		} catch (OAuthConfigurationException refused) {
			assertTrue(Set.of(OAuthException.Reason.CLIENT_ASSERTION_MALFORMED, OAuthException.Reason.CLIENT_ASSERTION_AUDIENCE_MISMATCH,
					OAuthException.Reason.CLIENT_ASSERTION_EXPIRED).contains(refused.getReason()));
			assertNull(refused.getCause());
			if (wrapped) assertFalse(isOrdinary(rest), "an ordinary assertion was refused");
		}
		assertEquals(1, calls.get());
	}

	/** Only the two claims that are read, in their plainest form: such an assertion must be accepted. */
	private static boolean isOrdinary(byte @NonNull [] payload) {
		if (payload.length > 1_000 || !(parsed(payload) instanceof JsonObject claims) || !claims.getMembers().keySet().equals(Set.of("aud", "exp")))
			return false;
		return namesOnlyTheAudience(claims) && claims.find("exp").orElseThrow() instanceof JsonNumber number
				&& number.getLongValueExact().filter(seconds -> seconds > NOW.getEpochSecond() && seconds < 4_102_444_800L).isPresent();
	}

	private static boolean namesOnlyTheAudience(@NonNull JsonObject claims) {
		JsonValue audience = claims.find("aud").orElse(null);
		return JsonString.fromValue(AUDIENCE).equals(audience)
				|| audience instanceof JsonArray array && array.getElements().equals(List.of(JsonString.fromValue(AUDIENCE)));
	}

	static void issuedToken(byte @NonNull [] input) {
		List<Optional<SecurityTokenType>> types = List.of(Optional.empty(), Optional.of(SecurityTokenType.accessTokenInstance()),
				Optional.of(SecurityTokenType.idTokenInstance()), Optional.of(SecurityTokenType.fromUri("urn:ietf:params:oauth:token-type:id-jag")));
		TokenExchangeRequest request = TokenExchangeRequest.withSubjectToken(SecurityToken.fromValue(SecurityTokenType.idTokenInstance(), "TEST-ONLY"))
				.requestedTokenType(types.get(M6FuzzOracle.choice(input, 0, 4)).orElse(null)).build();
		SecurityTokenType expected = request.expectedTokenType();
		byte[] body = tail(input);
		OAuthTokenExchangeResult result;
		try {
			TokenEndpointPayload payload = TokenResponseParser.parsePayload(response(200, body), NOW, System.nanoTime(), null, () -> NOW);
			payload.requireIssuedTokenType(expected);
			result = OAuthTokenExchangeResult.fromPayload(payload, expected);
		} catch (OAuthResponseException | OAuthValidationException | OAuthErrorResponseException refused) {
			assertNull(refused.getCause());
			return;
		}
		JsonObject document = assertInstanceOf(JsonObject.class, parsed(body));
		assertEquals(JsonString.fromValue(expected.getUri()), document.find("issued_token_type").orElseThrow());
		String issued = ((JsonString) document.find("access_token").orElseThrow()).getValue();
		if (result instanceof OAuthTokenExchangeResult.AccessTokenIssued access) {
			assertEquals(ACCESS_TOKEN, expected.getUri());
			assertEquals(issued, access.getTokens().getAccessToken().getValue());
			assertFalse(((JsonString) document.find("token_type").orElseThrow()).getValue().equalsIgnoreCase("N_A"));
		} else {
			OAuthTokenExchangeResult.SecurityTokenIssued other = assertInstanceOf(OAuthTokenExchangeResult.SecurityTokenIssued.class, result);
			assertNotEquals(ACCESS_TOKEN, expected.getUri());
			assertEquals(issued, other.getValue());
			assertEquals(expected, other.getSecurityToken().getType());
		}
		assertEquals("OAuthTokenExchangeResult{outcome=" + result.getClass().getSimpleName() + ", data=<redacted>}", result.toString());
	}

	static void claimsChallenge(byte @NonNull [] input) {
		int status = List.of(400, 200).get(M6FuzzOracle.choice(input, 0, 2));
		byte[] body = tail(input);
		OAuthErrorResponseException failure;
		try {
			RawResponse response = response(status, body);
			if (status == 200) {
				TokenResponseParser.parsePayload(response, NOW, System.nanoTime(), null, () -> NOW);
				return;
			}
			failure = TokenResponseParser.error(response, () -> NOW);
		} catch (OAuthErrorResponseException error) {
			failure = error;
		} catch (OAuthResponseException malformed) {
			return;
		}
		OAuthTokenRequestResult.Rejected rejected = assertInstanceOf(OAuthTokenRequestResult.Rejected.class, OAuthTokenRequestResult.fromEndpoint(failure));
		if (rejected.getClaimsChallenge().isEmpty()) return;
		String claims = rejected.getClaimsChallenge().orElseThrow();
		assertEquals(OAuthEndpointError.INTERACTION_REQUIRED, rejected.getError());
		assertEquals(Optional.of(JsonString.fromValue(claims)), assertInstanceOf(JsonObject.class, parsed(body)).find("claims"));
		assertTrue(claims.length() <= 8_192 && claims.chars().allMatch(c -> c >= 0x20 && c <= 0x7E));
		assertInstanceOf(JsonObject.class, parsed(claims.getBytes(StandardCharsets.US_ASCII)));
	}

	private static byte @NonNull [] tail(byte @NonNull [] input) { return input.length == 0 ? input : Arrays.copyOfRange(input, 1, input.length); }

	private static @NonNull RawResponse response(int status, byte @NonNull [] body) {
		return new RawResponse(status, HttpHeaders.of(Map.of(), (name, value) -> true), body.clone(), null, false, Duration.ZERO);
	}

	private static @Nullable JsonValue parsed(byte @NonNull [] document) {
		try { return JsonCodec.parse(document, JsonFuzzSupport.maximumCaps()); }
		catch (JsonParseException malformed) { return null; }
	}
}
