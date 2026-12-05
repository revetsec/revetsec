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
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.json.JsonObject;
import com.revetsec.testing.JsonText;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static com.revetsec.oauth.Phase2Fixtures.AUD;
import static com.revetsec.oauth.Phase2Fixtures.CLOCK;
import static com.revetsec.oauth.Phase2Fixtures.ISSUER;
import static com.revetsec.oauth.Phase2Fixtures.bearer;
import static com.revetsec.oauth.Phase2Fixtures.claims;
import static com.revetsec.oauth.Phase2Fixtures.jwt;
import static com.revetsec.oauth.Phase2Fixtures.keyJson;
import static com.revetsec.oauth.Phase2Fixtures.keys;
import static com.revetsec.oauth.Phase2Fixtures.token;

/**
 * {@link JwtAccessTokenValidator} with ML-DSA (RFC 9964 section 5; RFC 9068): ML-DSA is never in the default
 * allowlist, and only a Java runtime that provides each named parameter set builds a validator that names it; such a
 * validator accepts ML-DSA access tokens from {@code AKP} keys. The per-metadata validator built after discovery never
 * probes the runtime again, so a provider that disappears after the build gives typed rejections, never the build's
 * {@link IllegalStateException}.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class JwtAccessTokenValidatorMlDsaTests {
	private static final List<JwsAlgorithm> ML_DSA = List.of(JwsAlgorithm.ML_DSA_44, JwsAlgorithm.ML_DSA_65,
			JwsAlgorithm.ML_DSA_87);
	private static final String METADATA_PATH = "/.well-known/oauth-authorization-server";

	// R-SCOPE-1: the default, RS256 alone, refuses every ML-DSA access token at the header check on every runtime,
	// while RS256 tokens still validate.
	@Test
	void theDefaultRefusesAnMlDsaAccessToken() {
		JwtAccessTokenValidator validator = jwt().build();
		Assertions.assertInstanceOf(AccessTokenValidationResult.Succeeded.class, validator.validateResult(bearer(token(
				claims(ISSUER), "at+jwt"))));
		for (JwsAlgorithm algorithm : ML_DSA)
			Assertions.assertEquals(Optional.of(JoseException.Reason.ALGORITHM_NOT_ALLOWED), rejection(validator,
					mlDsaToken(algorithm, ISSUER, "key")), algorithm.name());
	}

	// Naming an ML-DSA algorithm follows the runtime: without it the build throws the fixed message; with it the
	// token reaches key selection, where the RSA key of the same kid does not fit it, and RS256 tokens validate only
	// when RS256 is named too. Every other configuration error still wins on every runtime.
	@Test
	void buildFollowsTheRuntime(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (JwsAlgorithm algorithm : ML_DSA) {
			Assertions.assertEquals("At least one public-key algorithm is required.", Assertions.assertThrows(
					IllegalArgumentException.class, () -> jwt().allowedAlgorithms(Set.of(algorithm, JwsAlgorithm.HS256))
							.build()).getMessage());
			Assertions.assertEquals("Expected audiences are required.", Assertions.assertThrows(
					IllegalStateException.class, () -> JwtAccessTokenValidator.withIssuer(ISSUER).jwksSource(keys())
							.allowedAlgorithms(Set.of(algorithm)).build()).getMessage());
			Assertions.assertEquals("Request timeout must not exceed the total deadline.", Assertions.assertThrows(
					IllegalArgumentException.class, () -> jwt().allowedAlgorithms(Set.of(algorithm))
							.requestTimeout(Duration.ofSeconds(10)).totalDeadline(Duration.ofSeconds(5)).build()).getMessage());

			JwtAccessTokenValidator.Builder alone = jwt().allowedAlgorithms(Set.of(algorithm));
			JwtAccessTokenValidator.Builder beside = jwt().allowedAlgorithms(Set.of(JwsAlgorithm.RS256, algorithm));
			if (!provided) {
				for (JwtAccessTokenValidator.Builder builder : List.of(alone, beside))
					Assertions.assertEquals("The Java runtime does not provide " + algorithm.getWireValue() + ".",
							Assertions.assertThrows(IllegalStateException.class, builder::build).getMessage());
				continue;
			}

			JwtAccessTokenValidator mlDsa = alone.build();
			Assertions.assertEquals(Optional.of(JoseException.Reason.KEY_ALGORITHM_MISMATCH), rejection(mlDsa,
					mlDsaToken(algorithm, ISSUER, "key")));
			Assertions.assertEquals(Optional.of(JoseException.Reason.UNKNOWN_KEY), rejection(mlDsa, mlDsaToken(
					algorithm, ISSUER, "unknown-kid")));
			Assertions.assertEquals(Optional.of(JoseException.Reason.ALGORITHM_NOT_ALLOWED), rejection(mlDsa, token(
					claims(ISSUER), "at+jwt")));

			JwtAccessTokenValidator mixed = beside.build();
			Assertions.assertInstanceOf(AccessTokenValidationResult.Succeeded.class, mixed.validateResult(bearer(token(
					claims(ISSUER), "at+jwt"))));
			Assertions.assertEquals(Optional.of(JoseException.Reason.UNKNOWN_KEY), rejection(mixed, mlDsaToken(
					algorithm, ISSUER, "unknown-kid")));
		}
	}

	// RFC 9068 with RFC 9964: an allowlist that names ML-DSA-65 accepts an at+jwt access token signed by an ML-DSA-65
	// key published as an AKP JWK beside an RS256 key, with the token's issuer, subject, client, scopes and audience. A
	// typ of JWT is still refused, as for every algorithm; an ML-DSA-44 token naming the ML-DSA-65 key is
	// ALGORITHM_NOT_ALLOWED, and so is the RS256 token, because only ML-DSA-65 is named. On a runtime without ML-DSA,
	// Bouncy Castle installed last supplies it.
	@Test
	void anExplicitAllowlistAcceptsAnMlDsa65AccessToken(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);

		if (provided) {
			assertMlDsa65AccessTokenIsAccepted();
			return;
		}

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			assertMlDsa65AccessTokenIsAccepted();
		}
	}

	// F13: the validator built for each discovered key set uses the bridge, so it never probes the runtime. With a
	// provider of ML-DSA installed for the public build and removed afterwards, discovery still builds it, and an
	// ML-DSA token whose kid no key has is UNKNOWN_KEY after one metadata and one key-set request.
	@Test
	void theLazyPerMetadataBuildNeverProbesTheRuntime(@NonNull TestReporter reporter) throws Exception {
		MlDsaRuntime.publish(reporter);

		for (JwsAlgorithm algorithm : ML_DSA) {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				String issuer = server.getBaseUri().toString();
				server.script(METADATA_PATH, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
						JsonObject.builder().put("issuer", issuer).put("jwks_uri", server.uri("/keys").toString()).build()
								.toJson())));
				server.script("/keys", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
						keyJson())));

				JwtAccessTokenValidator validator;
				try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
					validator = JwtAccessTokenValidator.withIssuer(issuer).expectedAudiences(Set.of(AUD))
							.allowedAlgorithms(Set.of(algorithm)).clock(CLOCK).httpClient(TestTls.httpClient()).build();
				}
				Assertions.assertEquals(0, server.getRequests().size());

				Assertions.assertEquals(Optional.of(JoseException.Reason.UNKNOWN_KEY), rejection(validator, mlDsaToken(
						algorithm, issuer, "unknown-kid")));
				Assertions.assertEquals(1, server.getHitCount(METADATA_PATH));
				Assertions.assertEquals(1, server.getHitCount("/keys"));
			}
		}
	}

	/**
	 * An {@code at+jwt} token for {@code algorithm} with the default claims for {@code issuer}, {@code kid} and an
	 * all-zero signature of the parameter set's exact length, so it passes the shape check and reaches key selection.
	 */
	private static @NonNull String mlDsaToken(@NonNull JwsAlgorithm algorithm,
																						@NonNull String issuer,
																						@NonNull String keyId) {
		int length = switch (algorithm) {
			case ML_DSA_44 -> 2_420;
			case ML_DSA_65 -> 3_309;
			case ML_DSA_87 -> 4_627;
			default -> throw new AssertionError(algorithm);
		};
		return TestJws.builder().alg(algorithm.getWireValue()).kid(keyId).typ("at+jwt").payload(JsonText.object(
				new ArrayList<>(claims(issuer).entrySet()))).withSignature(new byte[length]);
	}

	private static void assertMlDsa65AccessTokenIsAccepted() {
		MlDsaParameterSet set = MlDsaParameterSet.ML_DSA_65;
		byte[] seed = MlDsaTestKeys.seed(0x65);
		String keySet = TestJwk.keySet(List.of(TestJwk.withFixture(TestJwk.Fixture.IDP_SIGNING_RSA_2048).kid("key")
				.alg("RS256").toJson(), TestJwk.withMlDsaPublicKey(set, MlDsaTestKeys.publicKey(set, seed)).kid("ml-dsa")
				.toJson()));
		StaticJwksSource source = StaticJwksSource.fromJwks(Assertions.assertInstanceOf(JwksParseResult.Succeeded.class,
				Jwks.fromJsonResult(keySet)).getJwks());
		Assertions.assertEquals(2, source.getJwks().getKeys().size());
		JwtAccessTokenValidator validator = JwtAccessTokenValidator.withIssuer(ISSUER).expectedAudiences(Set.of(AUD))
				.jwksSource(source).clock(CLOCK).clockSkew(Duration.ZERO).allowedAlgorithms(Set.of(JwsAlgorithm.ML_DSA_65))
				.build();
		Map<String, String> claims = claims(ISSUER);

		VerifiedAccessToken accepted = Assertions.assertInstanceOf(AccessTokenValidationResult.Succeeded.class,
				validator.validateResult(bearer(MlDsaTestKeys.signedJws(set, seed, mlDsaAccessToken(set, "ml-dsa",
						"at+jwt", claims))))).getAccessToken();
		Assertions.assertEquals(ISSUER, accepted.getIssuer());
		Assertions.assertEquals(Optional.of("TEST-ONLY-subject"), accepted.getSubject());
		Assertions.assertEquals(Optional.of("TEST-ONLY-client"), accepted.getClientId());
		Assertions.assertEquals(Set.of("read", "write"), accepted.getScopes());
		Assertions.assertEquals(List.of(AUD), accepted.getAudiences());

		Assertions.assertInstanceOf(AccessTokenValidationResult.Rejected.class, validator.validateResult(bearer(
				MlDsaTestKeys.signedJws(set, seed, mlDsaAccessToken(set, "ml-dsa", "JWT", claims)))));
		Assertions.assertEquals(Optional.of(JoseException.Reason.ALGORITHM_NOT_ALLOWED), rejection(validator,
				MlDsaTestKeys.signedJws(MlDsaParameterSet.ML_DSA_44, seed, mlDsaAccessToken(MlDsaParameterSet.ML_DSA_44,
						"ml-dsa", "at+jwt", claims))));
		Assertions.assertEquals(Optional.of(JoseException.Reason.ALGORITHM_NOT_ALLOWED), rejection(validator, token(
				claims, "at+jwt")));
	}

	/**
	 * The header and payload of an access token for {@code set} with {@code kid}, {@code typ} and {@code claims}, ready
	 * to sign.
	 */
	private static TestJws.@NonNull Builder mlDsaAccessToken(@NonNull MlDsaParameterSet set,
																													 @NonNull String keyId,
																													 @NonNull String type,
																													 @NonNull Map<@NonNull String, @NonNull String> claims) {
		return TestJws.builder().alg(set.getStandardName()).kid(keyId).typ(type).payload(JsonText.object(
				new ArrayList<>(claims.entrySet())));
	}

	private static @NonNull Optional<JoseException.@NonNull Reason> rejection(@NonNull JwtAccessTokenValidator validator,
																																		 @NonNull String token) {
		return Assertions.assertInstanceOf(AccessTokenValidationResult.Rejected.class, validator.validateResult(bearer(
				token))).getJoseReason();
	}
}
