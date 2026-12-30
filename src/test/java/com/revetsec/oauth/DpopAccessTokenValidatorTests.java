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

import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.jose.JoseException;
import com.revetsec.jose.JwksUnavailableException;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.RemoteJwksSource;
import com.revetsec.oauth.AccessTokenValidationException.Reason;
import com.revetsec.oauth.DpopReplayCache.MarkResult;
import com.revetsec.testing.JsonText;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.RecordingObserver;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static com.revetsec.oauth.DpopTestProof.BASE;
import static com.revetsec.oauth.DpopTestProof.KEY;
import static com.revetsec.oauth.DpopTestProof.OTHER_KEY;
import static com.revetsec.oauth.DpopTestProof.PATH;
import static com.revetsec.oauth.DpopTestProof.confirmation;
import static com.revetsec.oauth.DpopTestProof.forToken;
import static com.revetsec.oauth.DpopTestProof.thumbprint;
import static com.revetsec.oauth.Phase2Fixtures.CLOCK;
import static com.revetsec.oauth.Phase2Fixtures.ISSUER;
import static com.revetsec.oauth.Phase2Fixtures.NOW;
import static com.revetsec.oauth.Phase2Fixtures.bearer;
import static com.revetsec.oauth.Phase2Fixtures.claims;
import static com.revetsec.oauth.Phase2Fixtures.inspect;
import static com.revetsec.oauth.Phase2Fixtures.jwt;
import static com.revetsec.oauth.Phase2Fixtures.response;
import static com.revetsec.oauth.Phase2Fixtures.token;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The checks of {@link DpopAccessTokenValidator}, their order and their outcomes.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class DpopAccessTokenValidatorTests {
	@Test void clientSignerAndResourceValidatorShareTheExactBinding() {
		DpopKey key = DpopKey.generate(new java.security.SecureRandom());
		String value = tokenWith(confirmation(key.getThumbprint()));
		AccessToken token = AccessToken.fromValue(value, key);
		var signer = new DpopRequestSigner(CLOCK, false, false);
		var signed = signer.sign(token, "GET", URI.create(BASE + PATH + "?ignored=true"));
		Setup server = new Setup();
		accepted(server.validator.validateResult("GET", PATH, List.of(signed.getAuthorizationHeaderValue()),
				List.of(signed.getDpopHeaderValue())));
		var handled = signed.processResponseResult(401, Map.of("WWW-Authenticate", List.of("DPoP error=\"use_dpop_nonce\""),
				"DPoP-Nonce", List.of("fresh")));
		var retry = assertInstanceOf(DpopResponseResult.RetryPrepared.class, handled).getRequest();
		assertNotEquals(signed.getDpopHeaderValue(), retry.getDpopHeaderValue());
		accepted(server.request(value, retry.getDpopHeaderValue()));
		assertInstanceOf(DpopResponseResult.NoRetry.class, retry.processResponseResult(401,
				Map.of("www-authenticate", List.of("DPoP error=use_dpop_nonce"), "dpop-nonce", List.of("last"))));
		assertInstanceOf(DpopResponseResult.Rejected.class, signed.processResponseResult(200, Map.of()));
		assertTrue(signer.sign(token, "GET", URI.create(BASE + PATH)).getDpopHeaderValue().length() < 8192);
	}

	private static final String TOKEN = boundToken(KEY);

	private static @NonNull String boundToken(@NonNull KeyPair key) { return tokenWith(confirmation(thumbprint(key))); }
	private static @NonNull String tokenWith(@Nullable String confirmation) {
		Map<String, String> claims = claims(ISSUER);
		if (confirmation != null) claims.put("cnf", confirmation);
		return token(claims, "at+jwt");
	}

	/** One validator with its observer and a replay cache that records every call. */
	private static final class Setup {
		final RecordingObserver<@NonNull AccessTokenObserver> events = RecordingObserver.fromInterface(AccessTokenObserver.class);
		final List<Duration> retentions = new ArrayList<>();
		final List<String> keys = new ArrayList<>();
		final InMemoryDpopReplayCache memory = InMemoryDpopReplayCache.fromDefaults();
		final DpopReplayCache cache = (key, retention, remaining) -> {
			this.retentions.add(retention);
			this.keys.add(key);
			return this.memory.markIfAbsent(key, retention, remaining);
		};
		final DpopAccessTokenValidator validator;

		Setup() { this(CLOCK, builder -> builder); }
		Setup(@NonNull Clock clock, @NonNull UnaryOperator<DpopAccessTokenValidator.@NonNull Builder> settings) {
			this(jwt().clock(clock), settings);
		}
		Setup(JwtAccessTokenValidator.@NonNull Builder tokens, @NonNull UnaryOperator<DpopAccessTokenValidator.@NonNull Builder> settings) {
			this.validator = settings.apply(dpop(tokens.observer(this.events.getObserver()).build()).replayCache(this.cache)).build();
		}

		@NonNull DpopAccessTokenResult request(@NonNull String token, @NonNull String proof) {
			return get(this.validator, token, proof);
		}
		int count(@NonNull String event) { return this.events.getCalls(event).size(); }
		void assertOneEvent(@NonNull String event) {
			assertEquals(event.equals("didValidateAccessToken") ? 1 : 0, count("didValidateAccessToken"));
			assertEquals(event.equals("didRejectAccessToken") ? 1 : 0, count("didRejectAccessToken"));
		}
	}

	private static DpopAccessTokenValidator.@NonNull Builder dpop(@NonNull AccessTokenValidator tokens) {
		return DpopAccessTokenValidator.withAccessTokenValidator(tokens).publicBaseUri(URI.create(BASE))
				.replayCache(InMemoryDpopReplayCache.fromDefaults());
	}
	private static @NonNull DpopAccessTokenResult get(@NonNull DpopAccessTokenValidator validator, @NonNull String token, @NonNull String proof) {
		return validator.validateResult("GET", PATH, List.of("DPoP " + token), List.of(proof));
	}
	private static @NonNull VerifiedAccessToken accepted(@NonNull DpopAccessTokenResult result) {
		return assertInstanceOf(DpopAccessTokenResult.Succeeded.class, result, () -> result instanceof DpopAccessTokenResult.Rejected rejected
				? rejected.getReason() + " " + rejected.getJoseReason() : result.toString()).getAccessToken();
	}
	private static void assertRejected(@NonNull Reason reason, JoseException.@Nullable Reason joseReason, @NonNull DpopError error,
			@NonNull DpopAccessTokenResult result) {
		DpopAccessTokenResult.Rejected rejected = assertInstanceOf(DpopAccessTokenResult.Rejected.class, result);
		assertEquals(reason, rejected.getReason());
		assertEquals(Optional.ofNullable(joseReason), rejected.getJoseReason());
		assertEquals(error, rejected.getError());
	}

	@Test void rfc9449ExampleRequestIsAccepted() throws Exception {
		// RFC 9449 figure 13 (the request) and section 6.1 (the thumbprint).
		String token = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
		String proof = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik"
				+ "VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR"
				+ "nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE"
				+ "QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIj"
				+ "oiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0Z"
				+ "WRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNF"
				+ "c05yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71E"
				+ "OptxRimPPToA1plemAgR6pxHF8y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA";
		Clock clock = Clock.fixed(Instant.ofEpochSecond(1_562_262_618), ZoneOffset.UTC);
		try (TestHttpsServer server = TestHttpsServer.start()) {
			response(server, "/inspect", 200, "application/json",
					"{\"active\":true,\"aud\":\"resource\",\"cnf\":" + confirmation("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I") + "}");
			TokenIntrospectionClient tokens = TokenIntrospectionClient.withOAuthClient(Phase2Fixtures.oauth(server).clock(clock).build())
					.expectedAudiences(Set.of(Phase2Fixtures.AUD)).build();
			DpopAccessTokenValidator validator = dpop(tokens).publicBaseUri(URI.create("https://resource.example.org")).build();
			assertEquals(Set.of("resource"), Set.copyOf(accepted(validator.validateResult("GET", "/protectedresource",
					List.of("DPoP " + token), List.of(proof))).getAudiences()));
		}
	}

	@Test void boundJwtIsAcceptedOnceWithOneEvent() {
		Setup setup = new Setup();
		String proof = forToken(TOKEN).sign();
		VerifiedAccessToken token = accepted(setup.request(TOKEN, proof));
		assertEquals(Optional.of("TEST-ONLY-subject"), token.getSubject());
		assertEquals(Set.of("read", "write"), token.getScopes());
		setup.assertOneEvent("didValidateAccessToken");
		assertEquals(List.of(Duration.ofMinutes(2).plusNanos(1)), setup.retentions);
		assertEquals(43, setup.keys.get(0).length());

		assertRejected(Reason.PROOF_REPLAYED, null, DpopError.INVALID_DPOP_PROOF, setup.request(TOKEN, proof));
		assertEquals(1, setup.count("didRejectAccessToken"));
		accepted(setup.request(TOKEN, forToken(TOKEN).id("another").sign()));
	}

	// Every row starts from an accepted request and changes one thing.
	@TestFactory @NonNull Stream<@NonNull DynamicTest> eachProofProblemHasItsReasonAndOneEvent() {
		Map<String, Case> cases = new LinkedHashMap<>();
		Reason malformed = Reason.PROOF_MALFORMED, refused = Reason.PROOF_JWS_REJECTED;
		JoseException.Reason claimProblem = JoseException.Reason.CLAIMS, header = JoseException.Reason.HEADER, key = JoseException.Reason.UNTRUSTED_KEY_REFERENCE;
		String valid = forToken(TOKEN).sign();
		String body = valid.substring(0, valid.lastIndexOf('.') + 1);
		cases.put("not a JWS", new Case("proof", malformed, JoseException.Reason.TOKEN_SYNTAX));
		cases.put("empty", new Case("", malformed, JoseException.Reason.TOKEN_SYNTAX));
		cases.put("two proofs joined", new Case(valid + ", " + valid, malformed, JoseException.Reason.TOKEN_SYNTAX));
		cases.put("encrypted", new Case("a.b.c.d.e", malformed, JoseException.Reason.ENCRYPTED_TOKEN));
		cases.put("JSON form", new Case("{}", malformed, JoseException.Reason.JSON_SERIALIZATION));
		cases.put("too long", new Case(forToken(TOKEN).claim("x", JsonText.string("x".repeat(8_192))).sign(), malformed, JoseException.Reason.TOKEN_TOO_LARGE));
		cases.put("type missing", new Case(forToken(TOKEN).header("typ", null).sign(), refused, JoseException.Reason.INVALID_TYPE));
		cases.put("type of a token", new Case(forToken(TOKEN).header("typ", "\"at+jwt\"").sign(), refused, JoseException.Reason.INVALID_TYPE));
		cases.put("critical header", new Case(forToken(TOKEN).header("crit", "[\"x\"]").sign(), refused, JoseException.Reason.CRITICAL_HEADER));
		cases.put("alg none", new Case(forToken(TOKEN).header("alg", "\"none\"").unsigned().unsigned(), refused, JoseException.Reason.ALGORITHM_NOT_ALLOWED));
		cases.put("alg HS256", new Case(forToken(TOKEN).header("alg", "\"HS256\"").sign(), refused, JoseException.Reason.ALGORITHM_NOT_ALLOWED));
		cases.put("algorithm not allowed", new Case(forToken(TOKEN, TestJws.Algorithm.ES384, Fixture.IDP_SIGNING_EC_P384.getKeyPair()).sign(), refused, JoseException.Reason.ALGORITHM_NOT_ALLOWED));
		cases.put("key missing", new Case(forToken(TOKEN).header("jwk", null).sign(), malformed, header));
		cases.put("key not an object", new Case(forToken(TOKEN).header("jwk", "\"x\"").sign(), malformed, header));
		cases.put("key ID only", new Case(forToken(TOKEN).header("jwk", null).header("kid", "\"x\"").sign(), malformed, header));
		cases.put("private key", new Case(forToken(TOKEN).header("jwk", TestJwk.withKeyPair(KEY).includePrivateMembers(true).toJson()).sign(), refused, key));
		cases.put("key off its curve", new Case(forToken(TOKEN).header("jwk", TestJwk.ecOffCurve().toJson()).sign(), refused, key));
		cases.put("key for another algorithm", new Case(forToken(TOKEN).header("jwk", TestJwk.withKeyPair(KEY).alg("ES384").toJson()).sign(), refused, key));
		cases.put("key of another type", new Case(forToken(TOKEN).header("jwk", TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).toJson()).sign(), refused, JoseException.Reason.KEY_ALGORITHM_MISMATCH));
		for (String reference : List.of("x5c", "x5u", "jku"))
			cases.put("key with " + reference, new Case(forToken(TOKEN).header("jwk", TestJwk.withKeyPair(KEY).member(reference, "\"https://keys.example/\"").toJson()).sign(), refused, key));
		cases.put("signed by another key", new Case(forToken(TOKEN).header("jwk", TestJwk.withKeyPair(OTHER_KEY).toJson()).sign(), refused, JoseException.Reason.SIGNATURE_MISMATCH));
		cases.put("short signature", new Case(body + TestJws.base64Url(new byte[63]), refused, JoseException.Reason.SIGNATURE_MALFORMED));
		cases.put("zero signature", new Case(body + TestJws.base64Url(new byte[64]), refused, JoseException.Reason.SIGNATURE_MALFORMED));
		cases.put("claims not an object", new Case(forToken(TOKEN).unsigned().payload("[]").sign(KEY.getPrivate()), malformed, claimProblem));
		for (String claim : List.of("jti", "htm", "htu", "iat", "ath")) {
			cases.put(claim + " missing", new Case(forToken(TOKEN).claim(claim, null).sign(), malformed, claimProblem));
			cases.put(claim + " null", new Case(forToken(TOKEN).claim(claim, "null").sign(), malformed, claimProblem));
			cases.put(claim + " of another type", new Case(forToken(TOKEN).claim(claim, claim.equals("iat") ? "\"1\"" : "1").sign(), malformed, claimProblem));
		}
		cases.put("jti empty", new Case(forToken(TOKEN).id("").sign(), malformed, claimProblem));
		cases.put("jti too long", new Case(forToken(TOKEN).id("x".repeat(257)).sign(), malformed, claimProblem));
		cases.put("iat out of range", new Case(forToken(TOKEN).claim("iat", "1e300").sign(), malformed, claimProblem));
		cases.put("another method", new Case(forToken(TOKEN).claim("htm", "\"POST\"").sign(), Reason.PROOF_METHOD_MISMATCH, null));
		cases.put("method in lower case", new Case(forToken(TOKEN).claim("htm", "\"get\"").sign(), Reason.PROOF_METHOD_MISMATCH, null));
		cases.put("another path", new Case(forToken(TOKEN).claim("htu", JsonText.string(BASE + "/reports/8")).sign(), Reason.PROOF_URI_MISMATCH, null));
		cases.put("another host", new Case(forToken(TOKEN).claim("htu", "\"https://other.example" + PATH + "\"").sign(), Reason.PROOF_URI_MISMATCH, null));
		cases.put("too old", new Case(forToken(TOKEN).issuedAt(NOW.minusSeconds(61)).sign(), Reason.PROOF_NOT_CURRENT, null));
		cases.put("in the future", new Case(forToken(TOKEN).issuedAt(NOW.plusSeconds(61)).sign(), Reason.PROOF_NOT_CURRENT, null));
		cases.put("for another token", new Case(forToken(boundToken(OTHER_KEY)).sign(), Reason.PROOF_TOKEN_HASH_MISMATCH, null));
		return cases.entrySet().stream().map(row -> DynamicTest.dynamicTest(row.getKey(), () -> {
			Setup setup = new Setup();
			assertRejected(row.getValue().reason(), row.getValue().joseReason(), DpopError.INVALID_DPOP_PROOF, setup.request(TOKEN, row.getValue().proof()));
			setup.assertOneEvent("didRejectAccessToken");
			assertEquals(0, setup.count("didValidateJwt") + setup.count("didFailToValidateJwt"), "The token must not be read before the proof passes");
			assertTrue(setup.keys.isEmpty(), "A refused proof must not be recorded");
		}));
	}
	private record Case(@NonNull String proof, @NonNull Reason reason, JoseException.@Nullable Reason joseReason) { }

	@TestFactory @NonNull Stream<@NonNull DynamicTest> authorizationValuesDecideWhetherACredentialWasPresented() {
		Map<String, List<String>> absent = new LinkedHashMap<>();
		absent.put("none", List.of());
		for (String value : List.of("Bearer " + TOKEN, "Basic dDp0", "DPoPx " + TOKEN, "DPoP-x " + TOKEN, "", " DPoP " + TOKEN, "Bearer a, DPoP b"))
			absent.put(value.length() > 24 ? value.substring(0, 24) : value, List.of(value));
		Map<String, List<String>> malformed = new LinkedHashMap<>();
		for (String value : List.of("DPoP", "DPoP ", "dpop\t" + TOKEN, "DPoP=" + TOKEN, "DPoP a b", "DPoP a,b", "DPoP =", "DPoP a=b", "DPoP ü", "DPoP a, Bearer b",
				"DPoP " + " ".repeat(61) + "a", "DPoP " + "a".repeat(65_537)))
			malformed.put(value.length() > 24 ? value.substring(0, 24) : value, List.of(value));
		malformed.put("the same value twice", List.of("DPoP " + TOKEN, "DPoP " + TOKEN));
		malformed.put("DPoP and Bearer", List.of("DPoP " + TOKEN, "Bearer " + TOKEN));
		malformed.put("two other schemes", List.of("Bearer " + TOKEN, "Bearer " + TOKEN));
		return Stream.concat(
				absent.entrySet().stream().map(row -> DynamicTest.dynamicTest("not presented: " + row.getKey(), () -> {
					Setup setup = new Setup();
					assertInstanceOf(DpopAccessTokenResult.NotPresented.class,
							setup.validator.validateResult("GET", PATH, row.getValue(), List.of(forToken(TOKEN).sign())));
					assertTrue(setup.events.getCalls().isEmpty());
				})),
				malformed.entrySet().stream().map(row -> DynamicTest.dynamicTest("malformed: " + row.getKey(), () -> {
					Setup setup = new Setup();
					assertRejected(Reason.MALFORMED_REQUEST, null, DpopError.INVALID_REQUEST,
							setup.validator.validateResult("GET", PATH, row.getValue(), List.of(forToken(TOKEN).sign())));
					setup.assertOneEvent("didRejectAccessToken");
				})));
	}

	@Test void schemeIsCaseInsensitiveAndExactlyOneProofIsRequired() {
		for (String prefix : List.of("DPoP ", "dpop ", "DPOP ", "dPoP" + " ".repeat(60)))
			accepted(new Setup().validator.validateResult("GET", PATH, List.of(prefix + TOKEN), List.of(forToken(TOKEN).sign())));
		Setup setup = new Setup();
		assertRejected(Reason.PROOF_MISSING, null, DpopError.INVALID_DPOP_PROOF,
				setup.validator.validateResult("GET", PATH, List.of("DPoP " + TOKEN), List.of()));
		assertRejected(Reason.PROOF_MALFORMED, null, DpopError.INVALID_DPOP_PROOF, setup.validator.validateResult("GET", PATH,
				List.of("DPoP " + TOKEN), List.of(forToken(TOKEN).sign(), forToken(TOKEN).id("second").sign())));
		assertEquals(2, setup.count("didRejectAccessToken"));
		assertTrue(setup.keys.isEmpty());
	}

	@Test void oddMethodsAndPathsAreRefusedWithoutAnException() {
		Setup setup = new Setup();
		for (String path : List.of("", "*", "reports/7", BASE + PATH, "//api.example.com" + PATH, "/reports/../reports/7", "/reports/%", "/reports/7?x=1", "/ré"))
			assertRejected(Reason.PROOF_URI_MISMATCH, null, DpopError.INVALID_DPOP_PROOF,
					setup.validator.validateResult("GET", path, List.of("DPoP " + TOKEN), List.of(forToken(TOKEN).sign())));
		for (String method : List.of("", "get", "GET ", "\u0000"))
			assertRejected(Reason.PROOF_METHOD_MISMATCH, null, DpopError.INVALID_DPOP_PROOF,
					setup.validator.validateResult(method, PATH, List.of("DPoP " + TOKEN), List.of(forToken(TOKEN).sign())));
	}

	// The wrapped validator's own checks still decide, and a token problem is never reported as a proof problem.
	@TestFactory @NonNull Stream<@NonNull DynamicTest> eachTokenProblemIsInvalidToken() {
		String thumbprint = thumbprint(KEY);
		Map<String, String> expired = claims(ISSUER);
		expired.put("cnf", confirmation(thumbprint));
		expired.put("exp", Long.toString(NOW.minusSeconds(1).getEpochSecond()));
		Map<String, String> audience = claims(ISSUER);
		audience.put("cnf", confirmation(thumbprint));
		audience.put("aud", "\"other\"");
		Map<String, String> client = claims(ISSUER);
		client.put("cnf", confirmation(thumbprint));
		client.put("client_id", "1");
		List<TokenCase> rows = new ArrayList<>(List.of(
				new TokenCase("expired", token(expired, "at+jwt"), Reason.JWT_REJECTED, JoseException.Reason.EXPIRED),
				new TokenCase("another audience", token(audience, "at+jwt"), Reason.JWT_REJECTED, JoseException.Reason.AUDIENCE_MISMATCH),
				new TokenCase("a bad claim", token(client, "at+jwt"), Reason.INVALID_CLAIM, null),
				new TokenCase("untyped", token(claims(ISSUER), null), Reason.JWT_REJECTED, JoseException.Reason.INVALID_TYPE),
				new TokenCase("opaque", "opaque", Reason.JWT_REJECTED, JoseException.Reason.TOKEN_SYNTAX),
				new TokenCase("unbound", tokenWith(null), Reason.CONFIRMATION_MISSING, null),
				new TokenCase("bound to another key", boundToken(OTHER_KEY), Reason.PROOF_KEY_MISMATCH, null)));
		for (String confirmation : List.of("null", "{}", "false", "\"" + thumbprint + "\"", "[]", "{\"jkt\":null}", "{\"jkt\":\"\"}", "{\"jkt\":\"" + thumbprint + "=\"}",
				"{\"jkt\":\"" + thumbprint.substring(1) + "\"}", "{\"jkt\":\"" + "+".repeat(43) + "\"}", "{\"x5t#S256\":\"" + thumbprint + "\"}",
				"{\"jkt\":\"" + thumbprint + "\",\"x5t#S256\":\"" + thumbprint + "\"}", "{\"jkt\":\"" + thumbprint + "\",\"kid\":\"x\"}",
				"{\"kc-jkt-type\":\"DPoP\"}", keycloakConfirmation(thumbprint, "\"Client-Attestation\""), keycloakConfirmation(thumbprint, "\"dpop\""), keycloakConfirmation(thumbprint, "null"),
				keycloakConfirmation(thumbprint, "\"DPoP\",\"x5t#S256\":\"" + thumbprint + "\""), "{\"x5t#S256\":\"" + thumbprint + "\",\"kc-jkt-type\":\"DPoP\"}"))
			rows.add(new TokenCase("cnf " + confirmation, tokenWith(confirmation), Reason.CONFIRMATION_NOT_VERIFIED, null));
		return rows.stream().map(row -> DynamicTest.dynamicTest(row.name(), () -> {
			Setup setup = new Setup();
			assertRejected(row.reason(), row.joseReason(), DpopError.INVALID_TOKEN, setup.request(row.token(), forToken(row.token()).sign()));
			setup.assertOneEvent("didRejectAccessToken");
			assertTrue(setup.keys.isEmpty(), "A refused token must not use up its proof");
		}));
	}
	private record TokenCase(@NonNull String name, @NonNull String token, @NonNull Reason reason, JoseException.@Nullable Reason joseReason) { }

	@Test void wrappedValidatorStillRefusesABoundTokenAsABearerToken() throws Exception {
		JwtAccessTokenValidator tokens = jwt().build();
		accepted(get(dpop(tokens).build(), TOKEN, forToken(TOKEN).sign()));
		assertEquals(Optional.of(JoseException.Reason.CONFIRMATION_NOT_VERIFIED),
				assertInstanceOf(AccessTokenValidationResult.Rejected.class, tokens.validateResult(bearer(TOKEN))).getJoseReason());
		assertInstanceOf(BearerTokenResult.Malformed.class, BearerToken.fromAuthorizationHeaderValuesResult(List.of("DPoP " + TOKEN)));

		try (TestHttpsServer server = TestHttpsServer.start()) {
			response(server, "/inspect", 200, "application/json", "{\"active\":true,\"aud\":\"resource\",\"cnf\":" + confirmation(thumbprint(KEY)) + "}");
			TokenIntrospectionClient opaque = inspect(server).build();
			accepted(get(dpop(opaque).build(), "opaque", forToken("opaque").sign()));
			assertEquals(Reason.CONFIRMATION_NOT_VERIFIED,
					assertInstanceOf(AccessTokenValidationResult.Rejected.class, opaque.validateResult(bearer("opaque"))).getReason());
		}
	}

	@Test void untypedCompatibilityModeKeepsItsOwnChecks() {
		Map<String, String> claims = claims(ISSUER);
		claims.put("cnf", confirmation(thumbprint(KEY)));
		String untyped = token(claims, null);
		Setup setup = new Setup(jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaims(Set.of("scope")), builder -> builder);
		accepted(setup.request(untyped, forToken(untyped).sign()));
		assertEquals(1, setup.count("didUseCompatibilityMode"));
		claims.put("nonce", "\"x\"");
		String identity = token(claims, null);
		assertRejected(Reason.UNTYPED_IDENTITY_CLAIM_PRESENT, null, DpopError.INVALID_TOKEN, setup.request(identity, forToken(identity).sign()));
	}

	// The claims of a bound access token of Keycloak 26.8.1: typ is DPoP instead of Bearer, and cnf also names the kind of key.
	@Test void keycloakBoundTokenIsAcceptedWhenTheValidatorRequiresItsTypeValue() {
		Map<String, String> claims = claims(ISSUER);
		claims.remove("client_id");
		claims.put("azp", "\"spa\"");
		claims.put("cnf", keycloakConfirmation(thumbprint(KEY), "\"DPoP\""));
		claims.put("typ", "\"DPoP\"");
		String bound = token(claims, "JWT");
		accepted(keycloak("DPoP").request(bound, forToken(bound).sign()));
		assertRejected(Reason.PROOF_KEY_MISMATCH, null, DpopError.INVALID_TOKEN, keycloak("DPoP").request(bound, forToken(bound, TestJws.Algorithm.ES256, OTHER_KEY).sign()));
		assertRejected(Reason.REQUIRED_CLAIM_MISMATCH, null, DpopError.INVALID_TOKEN, keycloak("Bearer").request(bound, forToken(bound).sign()));
		claims.put("typ", "\"ID\"");
		String identity = token(claims, "JWT");
		assertRejected(Reason.REQUIRED_CLAIM_MISMATCH, null, DpopError.INVALID_TOKEN, keycloak("DPoP").request(identity, forToken(identity).sign()));
	}
	private static @NonNull Setup keycloak(@NonNull String type) {
		return new Setup(jwt().compatibility(AccessTokenCompatibilityMode.UNTYPED_ACCESS_TOKENS).requiredClaimValues(Map.of("typ", type)), builder -> builder);
	}
	private static @NonNull String keycloakConfirmation(@NonNull String thumbprint, @NonNull String kind) {
		return "{\"jkt\":\"" + thumbprint + "\",\"kc-jkt-type\":" + kind + "}";
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> introspectionAppliesTheDpopProfile() {
		String bound = "\"cnf\":" + confirmation(thumbprint(KEY));
		Map<String, @Nullable Reason> rows = new LinkedHashMap<>();
		rows.put(bound, null);
		rows.put("\"token_type\":\"DPoP\"," + bound, null);
		rows.put("\"token_type\":\"dpop\"," + bound, null);
		rows.put("\"typ\":\"DPoP\",\"token_type\":\"DPoP\",\"cnf\":" + keycloakConfirmation(thumbprint(KEY), "\"DPoP\""), null);
		rows.put("\"token_type\":\"Bearer\"," + bound, Reason.TOKEN_TYPE_INVALID);
		rows.put("\"scope\":\"read\"", Reason.CONFIRMATION_MISSING);
		rows.put("\"cnf\":" + confirmation(thumbprint(OTHER_KEY)), Reason.PROOF_KEY_MISMATCH);
		rows.put("\"cnf\":null", Reason.CONFIRMATION_NOT_VERIFIED);
		rows.put("\"exp\":1," + bound, Reason.EXPIRED);
		return rows.entrySet().stream().map(row -> DynamicTest.dynamicTest(row.getKey(), () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				RecordingObserver<@NonNull AccessTokenObserver> events = RecordingObserver.fromInterface(AccessTokenObserver.class);
				response(server, "/inspect", 200, "application/json", "{\"active\":true,\"aud\":\"resource\"," + row.getKey() + "}");
				DpopAccessTokenResult result = get(dpop(inspect(server).observer(events.getObserver()).build()).build(), "opaque", forToken("opaque").sign());
				if (row.getValue() == null) accepted(result); else assertRejected(row.getValue(), null, DpopError.INVALID_TOKEN, result);
				assertEquals(row.getValue() == null ? 1 : 0, events.getCalls("didValidateAccessToken").size());
				assertEquals(row.getValue() == null ? 0 : 1, events.getCalls("didRejectAccessToken").size());
			}
		}));
	}

	@Test void introspectionIsNotCalledForABadProofAndItsFailuresStayDistinct() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			RecordingObserver<@NonNull AccessTokenObserver> events = RecordingObserver.fromInterface(AccessTokenObserver.class);
			DpopAccessTokenValidator validator = dpop(inspect(server).observer(events.getObserver()).build())
					.replayCache((key, retention, remaining) -> { throw new AssertionError("No proof may be recorded."); }).build();
			response(server, "/inspect", 200, "application/json", "{\"active\":false}");
			assertRejected(Reason.PROOF_NOT_CURRENT, null, DpopError.INVALID_DPOP_PROOF,
					get(validator, "opaque", forToken("opaque").issuedAt(NOW.minusSeconds(100)).sign()));
			assertEquals(0, server.getRequests().size());
			assertRejected(Reason.INACTIVE, null, DpopError.INVALID_TOKEN, get(validator, "opaque", forToken("opaque").sign()));
			assertEquals(1, server.getRequests().size());
			assertEquals(2, events.getCalls("didRejectAccessToken").size());

			response(server, "/inspect", 400, "application/json", "{\"error\":\"invalid_request\"}");
			DpopAccessTokenResult.RejectedEndpoint endpoint = assertInstanceOf(DpopAccessTokenResult.RejectedEndpoint.class,
					get(validator, "opaque", forToken("opaque").sign()));
			assertEquals(OAuthEndpointError.INVALID_REQUEST, endpoint.getError());
			assertEquals(400, endpoint.getStatus());
			response(server, "/inspect", 503, "application/json", "{}");
			assertThrows(OAuthException.class, () -> get(validator, "opaque", forToken("opaque").sign()));
			assertEquals(2, events.getCalls("didRejectAccessToken").size(), "An infrastructure failure is no verdict");
			assertEquals(0, events.getCalls("didValidateAccessToken").size());
		}
	}

	@Test void unavailableSigningKeysStayAnException() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			response(server, "/keys", 503, "application/json", "{}");
			RecordingObserver<@NonNull AccessTokenObserver> events = RecordingObserver.fromInterface(AccessTokenObserver.class);
			DpopAccessTokenValidator validator = dpop(jwt().jwksSource(RemoteJwksSource.withUri(server.uri("/keys")).httpClient(TestTls.httpClient()).build())
					.observer(events.getObserver()).build()).build();
			assertThrows(JwksUnavailableException.class, () -> get(validator, TOKEN, forToken(TOKEN).sign()));
			assertEquals(0, events.getCalls("didRejectAccessToken").size() + events.getCalls("didValidateAccessToken").size());
		}
	}

	@Test void proofWindowHasExactEdgesInBothDirections() {
		for (Map.Entry<String, Duration> row : Map.of(
				Long.toString(NOW.getEpochSecond() - 60), Duration.ofSeconds(60),
				Long.toString(NOW.getEpochSecond() + 60), Duration.ofSeconds(180),
				NOW.getEpochSecond() + ".25", Duration.ofMillis(120_250)).entrySet()) {
			Setup setup = new Setup();
			accepted(setup.request(TOKEN, forToken(TOKEN).claim("iat", row.getKey()).sign()));
			assertEquals(List.of(row.getValue().plusNanos(1)), setup.retentions, row.getKey());
		}
		for (String outside : List.of((NOW.getEpochSecond() - 61) + ".999999999", (NOW.getEpochSecond() + 60) + ".000000001"))
			assertRejected(Reason.PROOF_NOT_CURRENT, null, DpopError.INVALID_DPOP_PROOF,
					new Setup().request(TOKEN, forToken(TOKEN).claim("iat", outside).sign()));

		Setup narrow = new Setup(CLOCK, builder -> builder.proofWindow(Duration.ofSeconds(10)));
		accepted(narrow.request(TOKEN, forToken(TOKEN).issuedAt(NOW.minusSeconds(10)).sign()));
		assertEquals(List.of(Duration.ofSeconds(10).plusNanos(1)), narrow.retentions);
		assertRejected(Reason.PROOF_NOT_CURRENT, null, DpopError.INVALID_DPOP_PROOF,
				narrow.request(TOKEN, forToken(TOKEN).issuedAt(NOW.minusSeconds(11)).sign()));
	}

	@Test void proofThatExpiresWhileTheTokenIsCheckedIsRefused() {
		// The clock is read for the proof, for the token, and for the proof again.
		Setup setup = new Setup(clockReading(NOW, NOW, NOW.plusSeconds(61)), builder -> builder);
		assertRejected(Reason.PROOF_NOT_CURRENT, null, DpopError.INVALID_DPOP_PROOF, setup.request(TOKEN, forToken(TOKEN).sign()));
		assertTrue(setup.keys.isEmpty());
		Setup slower = new Setup(clockReading(NOW, NOW, NOW.plusSeconds(20), NOW.plusSeconds(20)), builder -> builder);
		accepted(slower.request(TOKEN, forToken(TOKEN).sign()));
		assertEquals(List.of(Duration.ofSeconds(100).plusNanos(1)), slower.retentions);
	}

	@Test void proofThatExpiresDuringTheCacheWriteIsRefusedAndStaysMarked() {
		Setup setup = new Setup(clockReading(NOW, NOW, NOW, NOW.plusMillis(1500)),
				builder -> builder.proofWindow(Duration.ofSeconds(10)));
		String proof = forToken(TOKEN).issuedAt(NOW.minusSeconds(9)).sign();
		assertRejected(Reason.PROOF_NOT_CURRENT, null, DpopError.INVALID_DPOP_PROOF, setup.request(TOKEN, proof));
		assertEquals(1, setup.keys.size());
		setup.assertOneEvent("didRejectAccessToken");
		assertRejected(Reason.PROOF_REPLAYED, null, DpopError.INVALID_DPOP_PROOF, get(sharing(setup.memory, NOW, 10), TOKEN, proof));
	}

	@Test void unavailableClockIsAConfigurationFailure() {
		Setup setup = new Setup(clockReading(), builder -> builder);
		assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE,
				assertThrows(OAuthConfigurationException.class, () -> setup.request(TOKEN, forToken(TOKEN).sign())).getReason());
		assertTrue(setup.events.getCalls().isEmpty());
	}

	private static @NonNull Clock clockReading(@NonNull Instant @NonNull ... readings) {
		Deque<Instant> remaining = new ArrayDeque<>(Arrays.asList(readings));
		return new Clock() {
			@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
			@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
			@Override public @NonNull Instant instant() { return remaining.remove(); }
		};
	}

	@Test void claimsThatRevetsecDoesNotUseAreIgnored() {
		accepted(new Setup().request(TOKEN, forToken(TOKEN).claim("nonce", "\"x\"").claim("exp", "1").claim("nbf", "\"later\"").claim("extra", "{}")
				.header("kid", "\"any\"").header("jku", "\"https://keys.example/\"").header("typ", "\"application/DPoP+JWT\"").sign()));
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> everyAsymmetricAlgorithmVerifiesWithAFittingKey() {
		Map<TestJws.Algorithm, Fixture> fixtures = new LinkedHashMap<>();
		for (TestJws.Algorithm rsa : List.of(TestJws.Algorithm.RS256, TestJws.Algorithm.RS384, TestJws.Algorithm.RS512, TestJws.Algorithm.PS256,
				TestJws.Algorithm.PS384, TestJws.Algorithm.PS512)) fixtures.put(rsa, Fixture.IDP_SIGNING_RSA_2048);
		fixtures.put(TestJws.Algorithm.ES256, Fixture.IDP_SIGNING_EC_P256);
		fixtures.put(TestJws.Algorithm.ES384, Fixture.IDP_SIGNING_EC_P384);
		fixtures.put(TestJws.Algorithm.ES512, Fixture.IDP_SIGNING_EC_P521);
		fixtures.put(TestJws.Algorithm.ED25519, Fixture.ED25519);
		fixtures.put(TestJws.Algorithm.EDDSA, Fixture.ED25519);
		// All are allowed at once, so an RSA key without alg still fits the one algorithm its proof names.
		Set<JwsAlgorithm> allowed = Set.of(JwsAlgorithm.RS256, JwsAlgorithm.RS384, JwsAlgorithm.RS512, JwsAlgorithm.PS256, JwsAlgorithm.PS384,
				JwsAlgorithm.PS512, JwsAlgorithm.ES256, JwsAlgorithm.ES384, JwsAlgorithm.ES512, JwsAlgorithm.ED25519, JwsAlgorithm.EDDSA);
		return fixtures.entrySet().stream().map(row -> DynamicTest.dynamicTest(row.getKey().getWireValue(), () -> {
			KeyPair key = row.getValue().getKeyPair();
			String token = boundToken(key);
			accepted(new Setup(CLOCK, builder -> builder.allowedAlgorithms(allowed)).request(token, forToken(token, row.getKey(), key).sign()));
		}));
	}

	@Test void mlDsaProofsNeedALongerLimitAndARuntimeThatHasMlDsa() {
		JwsAlgorithm algorithm = JwsAlgorithm.ML_DSA_65;
		MlDsaParameterSet set = MlDsaParameterSet.ML_DSA_65;
		if (!MlDsaRuntime.provides(set)) {
			assertThrows(IllegalStateException.class, () -> dpop(jwt().build()).allowedAlgorithms(Set.of(algorithm)).build());
			return;
		}
		byte[] seed = MlDsaTestKeys.seed(1);
		String jwk = TestJwk.withMlDsaPublicKey(set, MlDsaTestKeys.publicKey(set, seed)).toJson();
		String token = tokenWith(confirmation(thumbprint(jwk)));
		String proof = MlDsaTestKeys.signedJws(set, seed, forToken(token).header("alg", "\"ML-DSA-65\"").header("jwk", jwk).unsigned());
		assertRejected(Reason.PROOF_MALFORMED, JoseException.Reason.TOKEN_TOO_LARGE, DpopError.INVALID_DPOP_PROOF,
				new Setup(CLOCK, builder -> builder.allowedAlgorithms(Set.of(algorithm))).request(token, proof));
		accepted(new Setup(CLOCK, builder -> builder.allowedAlgorithms(Set.of(algorithm)).maximumProofLength(16_384)).request(token, proof));
	}

	@Test void browserExportedKeyIsAcceptedAndRsaKeysHaveSizeLimits() throws Exception {
		accepted(new Setup().request(TOKEN, forToken(TOKEN).header("jwk",
				TestJwk.withKeyPair(KEY).keyOps(List.of("verify")).member("ext", "true").toJson()).sign()));

		UnaryOperator<DpopAccessTokenValidator.Builder> rsa = builder -> builder.allowedAlgorithms(Set.of(JwsAlgorithm.RS256)).maximumProofLength(16_384);
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(4_096);
		KeyPair largest = generator.generateKeyPair();
		String token = boundToken(largest);
		accepted(new Setup(CLOCK, rsa).request(token, forToken(token, TestJws.Algorithm.RS256, largest).sign()));

		// One bit more is refused before the signature is checked, so any signature of the right length will do.
		BigInteger modulus = BigInteger.ONE.shiftLeft(4_096).setBit(0);
		String jwk = "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"n\":\"" + TestJwk.base64UrlUInt(modulus) + "\"}";
		assertRejected(Reason.PROOF_JWS_REJECTED, JoseException.Reason.UNTRUSTED_KEY_REFERENCE, DpopError.INVALID_DPOP_PROOF, new Setup(CLOCK, rsa).request(TOKEN,
				forToken(TOKEN).header("alg", "\"RS256\"").header("jwk", jwk).unsigned().withSignature(new byte[513])));
		assertRejected(Reason.PROOF_JWS_REJECTED, JoseException.Reason.UNTRUSTED_KEY_REFERENCE, DpopError.INVALID_DPOP_PROOF, new Setup(CLOCK, rsa).request(TOKEN,
				forToken(TOKEN).header("alg", "\"RS256\"").header("jwk", TestJwk.withFixture(Fixture.NEGATIVE_RSA_1024).toJson()).unsigned().withSignature(new byte[256])));
	}

	@Test void alteredSignatureOfAUsedProofIsStillAReplay() {
		Setup setup = new Setup();
		String proof = forToken(TOKEN).sign();
		accepted(setup.request(TOKEN, proof));
		int signature = proof.lastIndexOf('.') + 1;
		byte[] original = java.util.Base64.getUrlDecoder().decode(proof.substring(signature));
		BigInteger s = TestJws.curveOrder(TestJws.Algorithm.ES256).subtract(TestJws.ecdsaS(original));
		String twin = proof.substring(0, signature) + TestJws.base64Url(TestJws.ecdsaSignature(TestJws.ecdsaR(original), s, 32));
		assertNotEquals(proof, twin);
		assertRejected(Reason.PROOF_REPLAYED, null, DpopError.INVALID_DPOP_PROOF, setup.request(TOKEN, twin));
		accepted(new Setup().request(TOKEN, twin));
	}

	@Test void oneClientCannotUseUpAnotherClientsIdentifier() {
		Setup setup = new Setup();
		accepted(setup.request(TOKEN, forToken(TOKEN).sign()));
		String other = boundToken(OTHER_KEY);
		accepted(setup.request(other, forToken(other, TestJws.Algorithm.ES256, OTHER_KEY).sign()));
		assertEquals(2, Set.copyOf(setup.keys).size());
	}

	@Test void validatorsThatShareACacheShareItsRecords() {
		DpopReplayCache shared = InMemoryDpopReplayCache.fromDefaults();
		String proof = forToken(TOKEN).sign();
		accepted(get(dpop(jwt().build()).replayCache(shared).build(), TOKEN, proof));
		assertRejected(Reason.PROOF_REPLAYED, null, DpopError.INVALID_DPOP_PROOF, get(dpop(jwt().build()).replayCache(shared).build(), TOKEN, proof));
	}

	// The limit that Builder.proofWindow documents: validators that share an origin and a cache need the same window.
	@Test void usedProofIsRememberedUntilItsAgeIsTwiceTheWindowThatAcceptedIt() {
		AtomicLong elapsed = new AtomicLong();
		DpopReplayCache shared = new InMemoryDpopReplayCache(4, elapsed::get);
		String proof = forToken(TOKEN).sign();
		accepted(get(sharing(shared, NOW, 10), TOKEN, proof));

		elapsed.set(Duration.ofSeconds(19).toNanos());
		for (DpopAccessTokenValidator validator : List.of(sharing(shared, NOW.plusSeconds(19), 19), sharing(shared, NOW.plusSeconds(19), 300),
				sharing(shared, NOW.plusSeconds(9), 10)))
			assertRejected(Reason.PROOF_REPLAYED, null, DpopError.INVALID_DPOP_PROOF, get(validator, TOKEN, proof));

		elapsed.set(Duration.ofSeconds(20).toNanos());
		assertRejected(Reason.PROOF_NOT_CURRENT, null, DpopError.INVALID_DPOP_PROOF, get(sharing(shared, NOW.plusSeconds(20), 19), TOKEN, proof));
		assertRejected(Reason.PROOF_REPLAYED, null, DpopError.INVALID_DPOP_PROOF, get(sharing(shared, NOW.plusSeconds(10), 10), TOKEN, proof));
		elapsed.incrementAndGet();
		accepted(get(sharing(shared, NOW.plusSeconds(20).plusNanos(1), 21), TOKEN, proof));
	}
	private static @NonNull DpopAccessTokenValidator sharing(@NonNull DpopReplayCache cache, @NonNull Instant now, long windowSeconds) {
		return dpop(jwt().clock(Clock.fixed(now, ZoneOffset.UTC)).build()).replayCache(cache).proofWindow(Duration.ofSeconds(windowSeconds)).build();
	}

	@Test void concurrentUseOfOneProofHasOneWinner() throws Exception {
		DpopAccessTokenValidator validator = dpop(jwt().build()).build();
		String proof = forToken(TOKEN).sign();
		CountDownLatch release = new CountDownLatch(1);
		Callable<DpopAccessTokenResult> request = () -> { release.await(); return get(validator, TOKEN, proof); };
		ExecutorService executor = Executors.newFixedThreadPool(8);
		try {
			List<Future<DpopAccessTokenResult>> results = new ArrayList<>();
			for (int index = 0; index < 8; index++) results.add(executor.submit(request));
			release.countDown();
			int accepted = 0;
			for (Future<DpopAccessTokenResult> result : results) {
				if (result.get() instanceof DpopAccessTokenResult.Succeeded) accepted++;
				else assertRejected(Reason.PROOF_REPLAYED, null, DpopError.INVALID_DPOP_PROOF, result.get());
			}
			assertEquals(1, accepted);
		} finally {
			executor.shutdownNow();
		}
	}

	// Deliberate contract violation: a broken cache may return null.
	@SuppressWarnings("NullAway")
	@TestFactory @NonNull Stream<@NonNull DynamicTest> cacheThatCannotRecordNeverLetsAProofThrough() {
		Map<String, DpopReplayCache> broken = new LinkedHashMap<>();
		broken.put("full", (key, retention, remaining) -> MarkResult.CAPACITY_REFUSED);
		broken.put("unavailable", (key, retention, remaining) -> MarkResult.UNAVAILABLE);
		broken.put("indeterminate", (key, retention, remaining) -> MarkResult.INDETERMINATE);
		broken.put("null", (key, retention, remaining) -> null);
		broken.put("throws", (key, retention, remaining) -> { throw new IllegalStateException("TEST-ONLY-cache"); });
		broken.put("late", (key, retention, remaining) -> {
			long started = System.nanoTime();
			while (System.nanoTime() - started <= remaining.toNanos()) Thread.onSpinWait();
			return MarkResult.MARKED;
		});
		return broken.entrySet().stream().map(row -> DynamicTest.dynamicTest(row.getKey(), () -> {
			Setup setup = new Setup(jwt().requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1)), builder -> builder.replayCache(row.getValue()));
			OAuthConfigurationException failure = assertThrows(OAuthConfigurationException.class, () -> setup.request(TOKEN, forToken(TOKEN).sign()));
			assertEquals(row.getKey().equals("full") ? OAuthException.Reason.DPOP_REPLAY_CACHE_FULL : OAuthException.Reason.DPOP_REPLAY_CACHE_UNAVAILABLE,
					failure.getReason());
			assertEquals(0, setup.count("didValidateAccessToken") + setup.count("didRejectAccessToken"));
			assertTrue(failure.getCause() == null && !String.valueOf(failure.getMessage()).contains("TEST-ONLY"));
		}));
	}

	@Test void neitherResultsNorEventsHoldTheCredentialOrTheProof() {
		Setup setup = new Setup();
		String proof = forToken(TOKEN).sign();
		List<Object> values = new ArrayList<>(List.of(setup.request(TOKEN, proof), setup.request(TOKEN, proof), setup.validator, setup.memory,
				setup.validator.validateResult("GET", PATH, List.of(), List.of())));
		for (RecordingObserver.Call call : setup.events.getCalls()) {
			values.add(call);
			for (Object argument : call.getArguments()) if (argument != null) values.add(argument);
		}
		for (Object value : values)
			for (String secret : List.of(TOKEN, proof, thumbprint(KEY), "TEST-ONLY-proof", PATH, setup.keys.get(0)))
				assertFalse(value.toString().contains(secret), value.getClass().getName());
	}

	@Test void tokenLimitComesFromTheWrappedValidator() {
		Setup setup = new Setup(jwt().maximumTokenLength(8_192), builder -> builder);
		assertRejected(Reason.JWT_REJECTED, JoseException.Reason.TOKEN_SYNTAX, DpopError.INVALID_TOKEN,
				setup.request("a".repeat(8_192), forToken("a".repeat(8_192)).sign()));
		assertRejected(Reason.MALFORMED_REQUEST, null, DpopError.INVALID_REQUEST, setup.request("a".repeat(8_193), forToken("a".repeat(8_193)).sign()));
	}

	// Deliberate programmer misuse: these calls verify runtime rejection of required null inputs.
	@SuppressWarnings("NullAway")
	@Test void settingsAreCheckedAndNullRestoresDefaults() {
		JwtAccessTokenValidator tokens = jwt().build();
		assertThrows(NullPointerException.class, () -> DpopAccessTokenValidator.withAccessTokenValidator(null));
		assertThrows(IllegalStateException.class, () -> dpop(tokens).replayCache(null).build());
		assertThrows(IllegalStateException.class, () -> dpop(tokens).publicBaseUri(null).build());
		assertThrows(IllegalArgumentException.class, () -> dpop(tokens).allowedAlgorithms(Set.of()));
		assertThrows(IllegalArgumentException.class, () -> dpop(tokens).allowedAlgorithms(Set.of(JwsAlgorithm.ES256, JwsAlgorithm.HS256)));
		for (Duration window : List.of(Duration.ZERO, Duration.ofSeconds(9), Duration.ofMinutes(5).plusNanos(1)))
			assertThrows(IllegalArgumentException.class, () -> dpop(tokens).proofWindow(window));
		for (int length : List.of(0, 2_047, 65_537)) assertThrows(IllegalArgumentException.class, () -> dpop(tokens).maximumProofLength(length));
		for (String base : List.of("http://api.example.com", "http://localhost:8080", "/api", "https://user@api.example.com", "https://api.example.com?x=1",
				"https://api.example.com#x", "https://api.example.com/a/../b", "https://api.example.com/é"))
			assertThrows(IllegalArgumentException.class, () -> dpop(tokens).publicBaseUri(URI.create(base)).build(), base);
		assertNotNull(dpop(tokens).publicBaseUri(URI.create("http://localhost:8080")).allowInsecureLoopback(true).build());
		assertThrows(IllegalArgumentException.class, () -> dpop(tokens).publicBaseUri(URI.create("http://localhost:8080")).allowInsecureLoopback(true)
				.allowInsecureLoopback(null).build());

		assertEquals(Set.of(JwsAlgorithm.ES256), dpop(tokens).build().getAllowedAlgorithms());
		DpopAccessTokenValidator several = dpop(tokens).allowedAlgorithms(Set.of(JwsAlgorithm.ES256, JwsAlgorithm.PS256, JwsAlgorithm.ES384)).build();
		assertThrows(UnsupportedOperationException.class, () -> several.getAllowedAlgorithms().add(JwsAlgorithm.RS256));
		Setup reset = new Setup(CLOCK, builder -> builder.allowedAlgorithms(Set.of(JwsAlgorithm.ES384)).allowedAlgorithms(null)
				.proofWindow(Duration.ofSeconds(10)).proofWindow(null).maximumProofLength(65_536).maximumProofLength(null));
		accepted(reset.request(TOKEN, forToken(TOKEN).issuedAt(NOW.minusSeconds(60)).sign()));

		DpopAccessTokenValidator validator = reset.validator;
		assertThrows(NullPointerException.class, () -> validator.validateResult(null, PATH, List.of(), List.of()));
		assertThrows(NullPointerException.class, () -> validator.validateResult("GET", null, List.of(), List.of()));
		assertThrows(NullPointerException.class, () -> validator.validateResult("GET", PATH, null, List.of()));
		assertThrows(NullPointerException.class, () -> validator.validateResult("GET", PATH, List.of(), null));
	}

	@Test void hashesAgreeWithAnIndependentComputation() throws Exception {
		assertArrayEquals(java.security.MessageDigest.getInstance("SHA-256").digest("a".getBytes(StandardCharsets.US_ASCII)),
				java.util.Base64.getUrlDecoder().decode(DpopTestProof.sha256("a")));
	}
}
