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

package com.revetsec.oidc;

import com.revetsec.StateSealer;
import com.revetsec.internal.crypto.MlDsaParameterSet;
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.oauth.AuthorizationRedirect;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.testing.JsonText;
import com.revetsec.testing.MlDsaRuntime;
import com.revetsec.testing.MlDsaTestKeys;
import com.revetsec.testing.RecordingObserver;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestSealers;
import com.revetsec.testing.TestTls;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.parallel.ResourceLock;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactorySpi;
import java.security.Key;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.SignatureSpi;
import java.security.spec.KeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * {@link OidcClient} with ML-DSA (RFC 9964 section 5): ML-DSA ID tokens and signed UserInfo responses are used only
 * when the application names them, metadata that advertises ML-DSA adds nothing to the default, and only a Java
 * runtime that provides each named parameter set, and for ID tokens SHAKE256-512 too, builds such a client. The check
 * follows the client's own checks and precedes the OAuth engine's checks and every observer event. A hash digest that
 * disappears after the build fails closed as {@link OidcValidationException.Reason#ID_TOKEN_UNSUPPORTED}.
 * <p>
 * Where a test verifies real ML-DSA tokens, its keys are {@code AKP} JWKs and its tokens are signed with Bouncy
 * Castle's deterministic signer. It uses the runtime's own ML-DSA and SHAKE256-512 where both are provided, and Bouncy
 * Castle, installed last, for whatever is missing.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
@SuppressWarnings("try") // Each try scope installs a JCA provider for exactly its body; the handle is never read.
@ResourceLock("java.security.Security")
final class OidcClientMlDsaTests {
	private static final String ISSUER = "https://issuer.example";
	private static final URI CALLBACK = URI.create("https://rp.example/callback");
	private static final Instant NOW = Instant.parse("2026-09-29T12:00:00Z");
	private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
	private static final String CODE = "TEST-ONLY-code-sentinel";
	private static final String ACCESS = "TEST-ONLY-access-sentinel";
	private static final Set<String> ADVERTISED = Set.of("RS256", "HS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87");
	private static final List<JwsAlgorithm> ML_DSA = List.of(JwsAlgorithm.ML_DSA_44, JwsAlgorithm.ML_DSA_65,
			JwsAlgorithm.ML_DSA_87);
	private static final String DIGEST_MESSAGE =
			"The Java runtime does not provide SHAKE256, which ML-DSA ID token hashes require.";
	private static final String ML_DSA_ONLY_PROVIDER = MlDsaRuntime.TEST_PROVIDER_PREFIX + "MlDsaOnly";

	/**
	 * The OpenID Foundation Token Hash Algorithm Implementer's Guide (draft 00) example access token and its ML-DSA
	 * hash.
	 */
	private static final String GUIDE_ACCESS_TOKEN =
			"YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL";
	private static final String GUIDE_HASH = "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I";
	private static final String ML_DSA_KEY_ID = "ml-dsa";
	private static final List<String> FORM = List.of("application/x-www-form-urlencoded");

	// The client builds with an ML-DSA ID token algorithm, or an ML-DSA UserInfo algorithm beside RS256 ID tokens, only
	// where the runtime provides the named parameter set (and, for ID tokens, SHAKE256-512); otherwise the build throws
	// the fixed message naming it. With explicit metadata and lazy discovery alike.
	@Test
	void buildFollowsTheRuntime(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);
		boolean digestProvided = MlDsaRuntime.providesShake256();

		for (JwsAlgorithm algorithm : ML_DSA) {
			String name = algorithm.getWireValue();
			List<OidcClient.Builder> idTokens = List.of(
					client(ADVERTISED).idTokenSigningAlgorithms(Set.of(algorithm)),
					client(ADVERTISED).idTokenSigningAlgorithms(Set.of(JwsAlgorithm.RS256, algorithm)),
					OidcClient.withIssuer(ISSUER).clientId("client").redirectUri(CALLBACK)
							.idTokenSigningAlgorithms(Set.of(algorithm)));
			for (OidcClient.Builder builder : idTokens) {
				if (!provided)
					assertRefusal("The Java runtime does not provide " + name + ".", builder);
				else if (!digestProvided)
					assertRefusal(DIGEST_MESSAGE, builder);
				else
					Assertions.assertNotNull(builder.build());
			}

			OidcClient.Builder userInfo = client(ADVERTISED).userInfoSignedResponseAlgorithm(algorithm);
			if (provided)
				Assertions.assertNotNull(userInfo.build());
			else
				assertRefusal("The Java runtime does not provide " + name + ".", userInfo);
		}
	}

	// A runtime, or a provider, with ML-DSA but without SHAKE256-512 refuses ML-DSA ID tokens with the digest's
	// message, and still builds an ML-DSA UserInfo client, which hashes nothing. A test provider that offers only the
	// ML-DSA key factories and signatures shows this on every runtime that lacks the digest.
	@Test
	void mlDsaIdTokensAlsoNeedTheHashDigest(@NonNull TestReporter reporter) {
		MlDsaRuntime.publish(reporter);
		boolean digestProvided = MlDsaRuntime.providesShake256();
		Security.insertProviderAt(new MlDsaOnlyProvider(), 1);

		try {
			for (JwsAlgorithm algorithm : ML_DSA) {
				OidcClient.Builder idTokens = client(ADVERTISED).idTokenSigningAlgorithms(Set.of(algorithm));
				if (digestProvided)
					Assertions.assertNotNull(idTokens.build());
				else
					assertRefusal(DIGEST_MESSAGE, idTokens);
				Assertions.assertNotNull(client(ADVERTISED).userInfoSignedResponseAlgorithm(algorithm).build());
			}
		} finally {
			Security.removeProvider(ML_DSA_ONLY_PROVIDER);
		}
	}

	// R-RT-1: the client's own checks win over the runtime check: a missing client ID, HMAC without its compatibility
	// mode, and an ID token allowlist the metadata does not advertise. The runtime check then precedes the OAuth
	// engine's checks and every event: with HMAC compatibility enabled, a runtime without ML-DSA throws and reports
	// nothing, while a runtime with it builds and reports the mode once; and with a request timeout longer than the
	// total deadline, a runtime without ML-DSA gives the ML-DSA refusal and a runtime with it the engine's own.
	@Test
	void theMlDsaCheckPrecedesTheOAuthEngineChecks(@NonNull TestReporter reporter) {
		boolean provided = MlDsaRuntime.publish(reporter);
		boolean digestProvided = MlDsaRuntime.providesShake256();
		Set<JwsAlgorithm> mlDsa65 = Set.of(JwsAlgorithm.ML_DSA_65);

		Assertions.assertEquals("An OIDC client requires a client ID and browser authentication requires a callback URI.",
				Assertions.assertThrows(IllegalStateException.class, () -> OidcClient.withProviderMetadata(metadata(
						ADVERTISED)).redirectUri(CALLBACK).idTokenSigningAlgorithms(mlDsa65).build()).getMessage());
		Assertions.assertEquals("HMAC ID-token compatibility is not enabled.", Assertions.assertThrows(
				IllegalArgumentException.class, () -> client(ADVERTISED).idTokenSigningAlgorithms(Set.of(JwsAlgorithm.HS256,
						JwsAlgorithm.ML_DSA_65)).clientAuthentication(ClientAuthentication.fromClientSecretPost("s".repeat(32)))
						.build()).getMessage());
		Assertions.assertEquals("The provider does not advertise any of the client's configured ID-token signing algorithms.",
				Assertions.assertThrows(IllegalArgumentException.class, () -> client(Set.of("RS256"))
						.idTokenSigningAlgorithms(mlDsa65).build()).getMessage());
		Assertions.assertEquals("The configured UserInfo signing algorithm is not advertised.", Assertions.assertThrows(
				IllegalArgumentException.class, () -> OidcClient.withProviderMetadata(metadataBuilder(ADVERTISED)
						.userInfoSigningAlgValuesSupported(Set.of("RS256")).build()).clientId("client").redirectUri(CALLBACK)
						.userInfoSignedResponseAlgorithm(JwsAlgorithm.ML_DSA_65).build()).getMessage());

		RecordingObserver<OidcObserver> observer = RecordingObserver.fromInterface(OidcObserver.class);
		OidcClient.Builder compatibility = client(ADVERTISED).idTokenSigningAlgorithms(Set.of(JwsAlgorithm.HS256,
				JwsAlgorithm.ML_DSA_65)).compatibility(EnumSet.of(OidcCompatibilityMode.HMAC_ID_TOKENS))
				.clientAuthentication(ClientAuthentication.fromClientSecretPost("s".repeat(32)))
				.observer(observer.getObserver());
		if (provided && digestProvided) {
			Assertions.assertNotNull(compatibility.build());
			Assertions.assertEquals(List.of("didEnableCompatibilityMode"), observer.getCalls().stream()
					.map(RecordingObserver.Call::getMethodName).toList());
		} else {
			assertRefusal(provided ? DIGEST_MESSAGE : "The Java runtime does not provide ML-DSA-65.", compatibility);
			Assertions.assertEquals(List.of(), observer.getCalls());
		}

		RecordingObserver<OidcObserver> engineObserver = RecordingObserver.fromInterface(OidcObserver.class);
		OidcClient.Builder deadline = client(ADVERTISED).idTokenSigningAlgorithms(mlDsa65)
				.requestTimeout(Duration.ofSeconds(10)).totalDeadline(Duration.ofSeconds(5))
				.observer(engineObserver.getObserver());
		if (provided && digestProvided)
			Assertions.assertEquals("Request timeout must not exceed the total deadline.", Assertions.assertThrows(
					IllegalArgumentException.class, deadline::build).getMessage());
		else
			assertRefusal(provided ? DIGEST_MESSAGE : "The Java runtime does not provide ML-DSA-65.", deadline);
		Assertions.assertEquals(List.of(), engineObserver.getCalls());
	}

	// R-SCOPE-2: the default client allows RS256 alone, and metadata that advertises ML-DSA intersects with that
	// default but adds nothing, so a valid ML-DSA ID token from the token endpoint, signed by a key in the client's own
	// key source, is ALGORITHM_NOT_ALLOWED on every runtime, before any key is fetched. The keys are parsed while some
	// provider offers ML-DSA, so they are usable, and the client itself runs with none on a runtime without ML-DSA.
	@Test
	void theDefaultClientRefusesAnMlDsaIdTokenThatMetadataAdvertises(@NonNull TestReporter reporter) throws Exception {
		MlDsaRuntime.publish(reporter);
		StaticJwksSource keys;
		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			keys = keys(true);
		}
		Assertions.assertEquals(4, keys.getJwks().getKeys().size());

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				OidcClient client = OidcClient.withProviderMetadata(serverMetadata(server, ADVERTISED, null))
						.clientId("client").redirectUri(CALLBACK).clock(CLOCK).httpClient(TestTls.httpClient())
						.jwksSource(keys).build();

				OidcAuthenticationResult.RejectedIdToken rejected = Assertions.assertInstanceOf(
						OidcAuthenticationResult.RejectedIdToken.class, authenticate(server, client, set, ACCESS, Map.of()));
				Assertions.assertEquals(OidcValidationException.Reason.ALGORITHM_NOT_ALLOWED, rejected.getReason());
				Assertions.assertEquals(0, server.getHitCount("/jwks"));
			}
		}
	}

	// R-SCOPE-2: the effective set is the configured algorithms intersected with the advertised ones. A client that
	// names RS256 and ML-DSA-65 accepts a valid ML-DSA-65 ID token, and refuses a valid ML-DSA-44 one that metadata
	// advertises but the client does not name; against metadata that advertises RS256 alone, the same client refuses
	// the ML-DSA-65 token too. Every refusal is ALGORITHM_NOT_ALLOWED.
	@Test
	void advertisedAlgorithmsOnlyNarrowTheConfiguredOnes(@NonNull TestReporter reporter) throws Exception {
		withMlDsa(reporter, () -> {
			StaticJwksSource keys = keys(true);
			Set<JwsAlgorithm> configured = Set.of(JwsAlgorithm.RS256, JwsAlgorithm.ML_DSA_65);

			try (TestHttpsServer server = TestHttpsServer.start()) {
				OidcClient client = OidcClient.withProviderMetadata(serverMetadata(server, ADVERTISED, null))
						.clientId("client").redirectUri(CALLBACK).clock(CLOCK).httpClient(TestTls.httpClient())
						.jwksSource(keys).idTokenSigningAlgorithms(configured).build();

				Assertions.assertInstanceOf(OidcAuthenticationResult.Succeeded.class, authenticate(server, client,
						MlDsaParameterSet.ML_DSA_65, ACCESS, Map.of()));
				Assertions.assertEquals(OidcValidationException.Reason.ALGORITHM_NOT_ALLOWED, Assertions.assertInstanceOf(
						OidcAuthenticationResult.RejectedIdToken.class, authenticate(server, client,
								MlDsaParameterSet.ML_DSA_44, ACCESS, Map.of())).getReason());
			}

			try (TestHttpsServer server = TestHttpsServer.start()) {
				OidcClient client = OidcClient.withProviderMetadata(serverMetadata(server, Set.of("RS256"), null))
						.clientId("client").redirectUri(CALLBACK).clock(CLOCK).httpClient(TestTls.httpClient())
						.jwksSource(keys).idTokenSigningAlgorithms(configured).build();

				Assertions.assertEquals(OidcValidationException.Reason.ALGORITHM_NOT_ALLOWED, Assertions.assertInstanceOf(
						OidcAuthenticationResult.RejectedIdToken.class, authenticate(server, client,
								MlDsaParameterSet.ML_DSA_65, ACCESS, Map.of())).getReason());
				Assertions.assertEquals(0, server.getHitCount("/jwks"));
			}
		});
	}

	// RFC 9964 with OpenID Connect Core: a client that names one ML-DSA parameter set validates, for each set, an ID
	// token whose at_hash is the Token Hash guide's known answer for the guide's access token and whose c_hash is the
	// left half of SHAKE256-512 over the code, computed here with Bouncy Castle's digest; a changed at_hash or c_hash
	// is the matching hash mismatch. The same client verifies an ML-DSA back-channel logout token and an ML-DSA-signed
	// UserInfo response.
	@Test
	void mlDsaIdTokensLogoutTokensAndUserInfoVerify(@NonNull TestReporter reporter) throws Exception {
		Assertions.assertEquals(GUIDE_HASH, independentHash(GUIDE_ACCESS_TOKEN));

		withMlDsa(reporter, () -> {
			for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
				JwsAlgorithm algorithm = JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();

				try (TestHttpsServer server = TestHttpsServer.start()) {
					String issuer = server.getBaseUri().toString();
					OidcClient client = OidcClient.withProviderMetadata(serverMetadata(server, Set.of(set.getStandardName()),
							set.getStandardName())).clientId("client").redirectUri(CALLBACK).clock(CLOCK)
							.httpClient(TestTls.httpClient()).jwksSource(keys(false)).idTokenSigningAlgorithms(Set.of(algorithm))
							.userInfoSignedResponseAlgorithm(algorithm).build();

					OidcAuthentication authentication = Assertions.assertInstanceOf(OidcAuthenticationResult.Succeeded.class,
							authenticate(server, client, set, GUIDE_ACCESS_TOKEN, Map.of("at_hash", JsonText.string(GUIDE_HASH),
									"c_hash", JsonText.string(independentHash(CODE)), "sid", "\"session-42\""))).getAuthentication();
					Assertions.assertEquals(issuer, authentication.getIssuer());
					Assertions.assertEquals("subject", authentication.getSubject());
					Assertions.assertEquals(Optional.of(GUIDE_HASH), authentication.getIdToken().getClaims().getClaim("at_hash")
							.map(value -> ((com.revetsec.json.JsonString) value).getValue()));

					Assertions.assertEquals(OidcValidationException.Reason.ACCESS_TOKEN_HASH_MISMATCH,
							Assertions.assertInstanceOf(OidcAuthenticationResult.RejectedIdToken.class, authenticate(server, client,
									set, GUIDE_ACCESS_TOKEN, Map.of("at_hash", JsonText.string(independentHash(ACCESS))))).getReason());
					Assertions.assertEquals(OidcValidationException.Reason.CODE_HASH_MISMATCH,
							Assertions.assertInstanceOf(OidcAuthenticationResult.RejectedIdToken.class, authenticate(server, client,
									set, GUIDE_ACCESS_TOKEN, Map.of("c_hash", JsonText.string(independentHash(ACCESS))))).getReason());

					Map<String, String> logout = new LinkedHashMap<>();
					logout.put("iss", JsonText.string(issuer));
					logout.put("aud", "\"client\"");
					logout.put("sub", "\"subject\"");
					logout.put("sid", "\"session-42\"");
					logout.put("jti", "\"event-23\"");
					logout.put("iat", Long.toString(NOW.getEpochSecond()));
					logout.put("exp", Long.toString(NOW.plusSeconds(120).getEpochSecond()));
					logout.put("events", "{\"http://schemas.openid.net/event/backchannel-logout\":{}}");
					OidcBackChannelLogoutResult.Verified verified = Assertions.assertInstanceOf(
							OidcBackChannelLogoutResult.Verified.class, client.verifyBackChannelLogoutResult(FORM,
									("logout_token=" + signed(set, "logout+jwt", logout)).getBytes(StandardCharsets.UTF_8)));
					Assertions.assertEquals(issuer, verified.getIssuer());
					Assertions.assertEquals(Optional.of("session-42"), verified.getSessionId());
					Assertions.assertEquals(Optional.of("subject"), verified.getSubject());

					Map<String, String> userInfo = new LinkedHashMap<>();
					userInfo.put("iss", JsonText.string(issuer));
					userInfo.put("sub", "\"subject\"");
					userInfo.put("aud", "\"client\"");
					userInfo.put("name", "\"Test User\"");
					server.script("/userinfo", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200)
							.header("Content-Type", "application/jwt").body(signed(set, null, userInfo)).build()));
					OidcUserInfo info = Assertions.assertInstanceOf(OidcUserInfoResult.Succeeded.class,
							client.fetchUserInfoResult(authentication)).getUserInfo();
					Assertions.assertTrue(info.isSigned());
					Assertions.assertEquals("subject", info.getSubject());
					Assertions.assertEquals(issuer, info.getIssuer());
				}
			}
		});
	}

	// R-RT-5 and R-RT-6: the ID token, logout token and UserInfo validators are built at validation time without the
	// runtime check, so a provider removed after the client was built gives typed results, never the build's
	// IllegalStateException. On a runtime without ML-DSA, the client is built, its keys parsed and one authentication
	// completed while Bouncy Castle is installed last; after its removal, the keys parsed earlier no longer verify, so
	// for each parameter set a valid ML-DSA ID token is ID_TOKEN_SIGNATURE_INVALID, a valid ML-DSA logout token is
	// rejected as INVALID_TOKEN, and a signed UserInfo response for the earlier authentication is
	// USERINFO_SIGNATURE_INVALID. Where the runtime provides ML-DSA, nothing is removed and all three are accepted.
	@Test
	void validationAfterProviderRemovalGivesTypedResults(@NonNull TestReporter reporter) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);

		for (MlDsaParameterSet set : MlDsaParameterSet.values()) {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				if (provided) {
					withMlDsa(reporter, () -> {
						OidcClient client = removalClient(server, set);
						OidcAuthentication authentication = Assertions.assertInstanceOf(OidcAuthenticationResult.Succeeded.class,
								authenticate(server, client, set, ACCESS, Map.of())).getAuthentication();
						Assertions.assertInstanceOf(OidcAuthenticationResult.Succeeded.class, authenticate(server, client, set,
								ACCESS, Map.of()));
						Assertions.assertInstanceOf(OidcBackChannelLogoutResult.Verified.class,
								client.verifyBackChannelLogoutResult(FORM, logoutBody(server, set)));
						scriptSignedUserInfo(server, set);
						Assertions.assertTrue(Assertions.assertInstanceOf(OidcUserInfoResult.Succeeded.class,
								client.fetchUserInfoResult(authentication)).getUserInfo().isSigned());
					});
					continue;
				}

				OidcClient client;
				OidcAuthentication authentication;
				try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
					client = removalClient(server, set);
					authentication = Assertions.assertInstanceOf(OidcAuthenticationResult.Succeeded.class,
							authenticate(server, client, set, ACCESS, Map.of())).getAuthentication();
				}

				Assertions.assertEquals(OidcValidationException.Reason.ID_TOKEN_SIGNATURE_INVALID,
						Assertions.assertInstanceOf(OidcAuthenticationResult.RejectedIdToken.class, authenticate(server, client,
								set, ACCESS, Map.of())).getReason());
				Assertions.assertEquals(OidcBackChannelLogoutResult.Reason.INVALID_TOKEN, Assertions.assertInstanceOf(
						OidcBackChannelLogoutResult.Rejected.class, client.verifyBackChannelLogoutResult(FORM,
								logoutBody(server, set))).getReason());
				scriptSignedUserInfo(server, set);
				Assertions.assertEquals(OidcValidationException.Reason.USERINFO_SIGNATURE_INVALID,
						Assertions.assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(
								authentication)).getReason());
			}
		}
	}

	// node-oidc-provider 9.12.2's captured ML-DSA-44 ID token (3,504 characters, no at_hash or c_hash) validates as an
	// ID token at its capture time against the captured key set, for its client and nonce, through the validator the
	// client uses; one second past its exp plus the skew it is EXPIRED.
	@Test
	void theCapturedMlDsa44IdTokenValidates(@NonNull TestReporter reporter) throws Exception {
		String compact = capture("algorithms-ml-dsa-44-id-token.jwt").strip();
		String keySet = capture("algorithms-jwks.json");
		Assertions.assertEquals(3_504, compact.length());
		Instant finishedAt = Instant.parse("2026-09-28T03:33:55Z");

		withMlDsa(reporter, () -> {
			StaticJwksSource source = StaticJwksSource.fromJwks(Assertions.assertInstanceOf(JwksParseResult.Succeeded.class,
					Jwks.fromJsonResult(keySet)).getJwks());
			Assertions.assertEquals(11, source.getJwks().getKeys().size());
			IdToken idToken = validator(source, finishedAt).validate(compact, "WbJpzm8JrIWOYMOB4F14Tw", ACCESS, CODE, null,
					Set.of());
			Assertions.assertEquals(Optional.of("test-user"), idToken.getClaims().getSubject());
			Assertions.assertEquals(compact, idToken.toCompactSerialization());

			Instant expiresAt = idToken.getClaims().getExpiresAt().orElseThrow();
			Assertions.assertEquals(OidcValidationException.Reason.EXPIRED, Assertions.assertThrows(
					OidcValidationException.class, () -> validator(source, expiresAt.plusSeconds(60)).validate(compact,
							"WbJpzm8JrIWOYMOB4F14Tw", ACCESS, CODE, null, Set.of())).getReason());
		});
	}

	// A hash claim is compared with the credential's hash: equal passes; different, or a credential the hash refuses
	// (an IAE), is the claim's reason; a digest that the runtime no longer provides (an ISE) is ID_TOKEN_UNSUPPORTED.
	@Test
	void aMissingHashDigestIsAnUnsupportedIdToken() {
		for (JwsAlgorithm algorithm : ML_DSA) {
			for (OidcValidationException.Reason reason : List.of(OidcValidationException.Reason.ACCESS_TOKEN_HASH_MISMATCH,
					OidcValidationException.Reason.CODE_HASH_MISMATCH)) {
				IdTokenValidator.checkHashValue("expected", algorithm, ACCESS, reason, (named, credential) -> "expected");

				Assertions.assertEquals(reason, Assertions.assertThrows(OidcValidationException.class,
						() -> IdTokenValidator.checkHashValue("other", algorithm, ACCESS, reason,
								(named, credential) -> "expected")).getReason());
				Assertions.assertEquals(reason, Assertions.assertThrows(OidcValidationException.class,
						() -> IdTokenValidator.checkHashValue("expected", algorithm, ACCESS, reason, (named, credential) -> {
							throw new IllegalArgumentException("not ASCII");
						})).getReason());
				Assertions.assertEquals(OidcValidationException.Reason.ID_TOKEN_UNSUPPORTED, Assertions.assertThrows(
						OidcValidationException.class, () -> IdTokenValidator.checkHashValue("expected", algorithm, ACCESS,
								reason, (named, credential) -> {
									throw new IllegalStateException("The required ID token hash is unavailable.");
								})).getReason());
			}
		}

		// The production hash function gives the same outcomes on every runtime.
		for (JwsAlgorithm algorithm : List.of(JwsAlgorithm.RS256, JwsAlgorithm.ES384, JwsAlgorithm.EDDSA))
			IdTokenValidator.checkHashValue(IdTokenHash.hash(algorithm, ACCESS), algorithm, ACCESS,
					OidcValidationException.Reason.ACCESS_TOKEN_HASH_MISMATCH, IdTokenHash::hash);
		Assertions.assertEquals(OidcValidationException.Reason.CODE_HASH_MISMATCH, Assertions.assertThrows(
				OidcValidationException.class, () -> IdTokenValidator.checkHashValue("x", JwsAlgorithm.RS256,
						"café", OidcValidationException.Reason.CODE_HASH_MISMATCH, IdTokenHash::hash)).getReason());
	}

	private static OidcProviderMetadata.@NonNull Builder metadataBuilder(@NonNull Set<@NonNull String> advertised) {
		return OidcProviderMetadata.withIssuer(ISSUER).authorizationEndpoint(URI.create(ISSUER + "/authorize"))
				.tokenEndpoint(URI.create(ISSUER + "/token")).jwksUri(URI.create(ISSUER + "/jwks"))
				.idTokenSigningAlgValuesSupported(advertised);
	}

	private static @NonNull OidcProviderMetadata metadata(@NonNull Set<@NonNull String> advertised) {
		return metadataBuilder(advertised).build();
	}

	/**
	 * A client builder over explicit metadata that advertises {@code advertised}, with RS256 ID tokens by default.
	 */
	private static OidcClient.@NonNull Builder client(@NonNull Set<@NonNull String> advertised) {
		return OidcClient.withProviderMetadata(metadata(advertised)).clientId("client").redirectUri(CALLBACK);
	}

	private static void assertRefusal(@NonNull String message,
																		OidcClient.@NonNull Builder builder) {
		Assertions.assertEquals(message, Assertions.assertThrows(IllegalStateException.class, builder::build)
				.getMessage());
	}

	/**
	 * Runs {@code scenario} with ML-DSA and SHAKE256-512 available: the runtime's own where both are provided, and
	 * Bouncy Castle, installed last, for whatever is missing.
	 */
	private static void withMlDsa(@NonNull TestReporter reporter,
																@NonNull Scenario scenario) throws Exception {
		boolean provided = MlDsaRuntime.publish(reporter);

		if (provided && MlDsaRuntime.providesShake256()) {
			scenario.run();
			return;
		}

		try (MlDsaTestKeys.Installation ignored = MlDsaTestKeys.installBouncyCastleLast()) {
			scenario.run();
		}
	}

	/**
	 * A test step that may throw.
	 */
	@FunctionalInterface
	private interface Scenario {
		void run() throws Exception;
	}

	/**
	 * Metadata for {@code server}'s endpoints, advertising {@code advertised} ID token algorithms and, unless
	 * {@code userInfo} is {@code null}, that UserInfo signing algorithm.
	 */
	private static @NonNull OidcProviderMetadata serverMetadata(@NonNull TestHttpsServer server,
																															@NonNull Set<@NonNull String> advertised,
																															@Nullable String userInfo) {
		OidcProviderMetadata.Builder builder = OidcProviderMetadata.withIssuer(server.getBaseUri().toString())
				.authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token"))
				.jwksUri(server.uri("/jwks")).userInfoEndpoint(server.uri("/userinfo"))
				.idTokenSigningAlgValuesSupported(advertised);
		return (userInfo == null ? builder : builder.userInfoSigningAlgValuesSupported(Set.of(userInfo))).build();
	}

	/**
	 * A static source over this class's ML-DSA test key for each parameter set, each under its own kid, and, if
	 * {@code withRsa}, the RS256 key {@code key} first.
	 */
	private static @NonNull StaticJwksSource keys(boolean withRsa) {
		List<String> keys = new ArrayList<>();
		if (withRsa)
			keys.add(TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toJson());
		for (MlDsaParameterSet set : MlDsaParameterSet.values())
			keys.add(TestJwk.withMlDsaPublicKey(set, MlDsaTestKeys.publicKey(set, seed(set))).kid(keyId(set)).toJson());
		return StaticJwksSource.fromJwks(Assertions.assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(
				TestJwk.keySet(keys))).getJwks());
	}

	/**
	 * A client for {@code server} that names {@code set} alone for ID tokens and UserInfo, over this class's ML-DSA
	 * test keys, parsed now.
	 */
	private static @NonNull OidcClient removalClient(@NonNull TestHttpsServer server,
																									 @NonNull MlDsaParameterSet set) {
		JwsAlgorithm algorithm = JwsAlgorithm.findByWireValue(set.getStandardName()).orElseThrow();
		return OidcClient.withProviderMetadata(serverMetadata(server, Set.of(set.getStandardName()),
				set.getStandardName())).clientId("client").redirectUri(CALLBACK).clock(CLOCK).httpClient(TestTls.httpClient())
				.jwksSource(keys(false)).idTokenSigningAlgorithms(Set.of(algorithm)).userInfoSignedResponseAlgorithm(algorithm)
				.build();
	}

	/**
	 * A back-channel logout request body carrying a valid logout token from {@code server}'s issuer, signed by
	 * {@code set}'s test key.
	 */
	private static byte @NonNull [] logoutBody(@NonNull TestHttpsServer server,
																						 @NonNull MlDsaParameterSet set) {
		Map<String, String> logout = new LinkedHashMap<>();
		logout.put("iss", JsonText.string(server.getBaseUri().toString()));
		logout.put("aud", "\"client\"");
		logout.put("sub", "\"subject\"");
		logout.put("sid", "\"session-42\"");
		logout.put("jti", "\"event-23\"");
		logout.put("iat", Long.toString(NOW.getEpochSecond()));
		logout.put("exp", Long.toString(NOW.plusSeconds(120).getEpochSecond()));
		logout.put("events", "{\"http://schemas.openid.net/event/backchannel-logout\":{}}");
		return ("logout_token=" + signed(set, "logout+jwt", logout)).getBytes(StandardCharsets.UTF_8);
	}

	/**
	 * Scripts {@code server}'s UserInfo endpoint to answer with a valid response signed by {@code set}'s test key.
	 */
	private static void scriptSignedUserInfo(@NonNull TestHttpsServer server,
																					 @NonNull MlDsaParameterSet set) {
		Map<String, String> userInfo = new LinkedHashMap<>();
		userInfo.put("iss", JsonText.string(server.getBaseUri().toString()));
		userInfo.put("sub", "\"subject\"");
		userInfo.put("aud", "\"client\"");
		server.script("/userinfo", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200)
				.header("Content-Type", "application/jwt").body(signed(set, null, userInfo)).build()));
	}

	private static byte @NonNull [] seed(@NonNull MlDsaParameterSet set) {
		return MlDsaTestKeys.seed(0x70 + MlDsaTestKeys.number(set));
	}

	private static @NonNull String keyId(@NonNull MlDsaParameterSet set) {
		return ML_DSA_KEY_ID + "-" + set.getStandardName();
	}

	/**
	 * A compact JWS of {@code claims} with {@code alg} the set's name, its test key's kid and {@code typ}, signed by
	 * that key.
	 */
	private static @NonNull String signed(@NonNull MlDsaParameterSet set,
																				@Nullable String type,
																				@NonNull Map<@NonNull String, @NonNull String> claims) {
		return MlDsaTestKeys.signedJws(set, seed(set), TestJws.builder().alg(set.getStandardName()).kid(keyId(set))
				.typ(type).payload(JsonText.object(new ArrayList<>(claims.entrySet()))));
	}

	/**
	 * Begins an authentication, answers its token request with {@code access} and an ID token for {@code set} that
	 * carries the request's nonce and {@code extra}, and completes it with {@link #CODE}.
	 */
	private static @NonNull OidcAuthenticationResult authenticate(@NonNull TestHttpsServer server,
																																@NonNull OidcClient client,
																																@NonNull MlDsaParameterSet set,
																																@NonNull String access,
																																@NonNull Map<@NonNull String, @NonNull String> extra) throws Exception {
		AuthorizationRedirect redirect = client.beginAuthentication();
		Map<String, String> claims = new LinkedHashMap<>();
		claims.put("iss", JsonText.string(server.getBaseUri().toString()));
		claims.put("sub", "\"subject\"");
		claims.put("aud", "\"client\"");
		claims.put("exp", Long.toString(NOW.plusSeconds(300).getEpochSecond()));
		claims.put("iat", Long.toString(NOW.getEpochSecond()));
		claims.put("nonce", JsonText.string(parameter(redirect, "nonce")));
		claims.putAll(extra);
		server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200)
				.header("Content-Type", "application/json").body(("{\"access_token\":" + JsonText.string(access)
						+ ",\"token_type\":\"Bearer\",\"expires_in\":300,\"id_token\":" + JsonText.string(signed(set, null,
						claims)) + "}").getBytes(StandardCharsets.UTF_8)).build()));
		return client.completeAuthenticationResult(callback(redirect), sealed(redirect), CALLBACK);
	}

	/**
	 * The ML-DSA {@code at_hash} or {@code c_hash} of {@code value}, computed with Bouncy Castle's SHAKE256 directly:
	 * the left 32 octets of a 64-octet output over its ASCII octets, in unpadded base64url.
	 */
	private static @NonNull String independentHash(@NonNull String value) {
		byte[] input = value.getBytes(StandardCharsets.US_ASCII);
		byte[] output = new byte[64];
		SHAKEDigest digest = new SHAKEDigest(256);
		digest.update(input, 0, input.length);
		digest.doFinal(output, 0, output.length);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(java.util.Arrays.copyOf(output, 32));
	}

	/**
	 * The ID token validator {@link OidcClient} would build for node-oidc-provider's ML-DSA-44 test client, with a
	 * clock stopped at {@code now}.
	 */
	private static @NonNull IdTokenValidator validator(@NonNull StaticJwksSource source,
																										 @NonNull Instant now) {
		return new IdTokenValidator("https://localhost:3000", "revetsec-test-client-ml-dsa-44", source,
				Set.of(JwsAlgorithm.ML_DSA_44), Set.of(), Set.of(), Duration.ofSeconds(60), Duration.ofMinutes(5),
				Clock.fixed(now, ZoneOffset.UTC));
	}

	private static @NonNull String capture(@NonNull String name) throws IOException {
		try (@Nullable InputStream stream = OidcClientMlDsaTests.class.getResourceAsStream(
				"/fixtures/node-oidc-provider/2026-09-28/" + name)) {
			if (stream == null)
				throw new IllegalStateException("Missing capture " + name);
			return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
		}
	}

	private static @NonNull String parameter(@NonNull AuthorizationRedirect redirect,
																					 @NonNull String name) throws Exception {
		return QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValues(name).get(0);
	}

	private static @NonNull AuthorizationResponse callback(@NonNull AuthorizationRedirect redirect) throws Exception {
		return Assertions.assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
				AuthorizationResponse.fromQueryStringResult("state=" + parameter(redirect, "state") + "&code=" + CODE))
				.getResponse();
	}

	private static @NonNull PendingAuthorizationSource sealed(@NonNull AuthorizationRedirect redirect) {
		StateSealer sealer = TestSealers.fromFixedKey();
		return PendingAuthorizationSource.fromSealedForm(redirect.getPendingAuthorization().toSealedForm(sealer, "oidc"),
				sealer, "oidc");
	}

	/**
	 * A test provider that offers only the ML-DSA key factories and signatures, whose engines refuse every operation,
	 * so that the build-time lookups succeed where no other provider offers them.
	 */
	@SuppressWarnings("serial")
	private static final class MlDsaOnlyProvider extends Provider {
		private MlDsaOnlyProvider() {
			super(ML_DSA_ONLY_PROVIDER, "1.0", "Test-only ML-DSA lookups");
			for (String name : List.of("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")) {
				put("KeyFactory." + name, RefusingKeyFactory.class.getName());
				put("Signature." + name, RefusingSignature.class.getName());
			}
		}
	}

	/**
	 * A key factory that refuses every operation.
	 */
	public static final class RefusingKeyFactory extends KeyFactorySpi {
		/**
		 * Creates the engine for the provider.
		 */
		public RefusingKeyFactory() {
			// No state.
		}

		@Override
		protected @NonNull PublicKey engineGeneratePublic(@NonNull KeySpec keySpec) {
			throw new UnsupportedOperationException("test-only engine");
		}

		@Override
		protected @NonNull PrivateKey engineGeneratePrivate(@NonNull KeySpec keySpec) {
			throw new UnsupportedOperationException("test-only engine");
		}

		@Override
		protected <T extends KeySpec> @NonNull T engineGetKeySpec(@NonNull Key key,
																															@NonNull Class<@NonNull T> keySpec) {
			throw new UnsupportedOperationException("test-only engine");
		}

		@Override
		protected @NonNull Key engineTranslateKey(@NonNull Key key) {
			throw new UnsupportedOperationException("test-only engine");
		}
	}

	/**
	 * A signature engine that refuses every operation.
	 */
	public static final class RefusingSignature extends SignatureSpi {
		/**
		 * Creates the engine for the provider.
		 */
		public RefusingSignature() {
			// No state.
		}

		@Override
		protected void engineInitVerify(@NonNull PublicKey publicKey) {
			throw new UnsupportedOperationException("test-only engine");
		}

		@Override
		protected void engineInitSign(@NonNull PrivateKey privateKey) {
			throw new UnsupportedOperationException("test-only engine");
		}

		@Override
		protected void engineUpdate(byte b) {
			throw new UnsupportedOperationException("test-only engine");
		}

		@Override
		protected void engineUpdate(byte @NonNull [] b,
																int off,
																int len) {
			throw new UnsupportedOperationException("test-only engine");
		}

		@Override
		protected byte @NonNull [] engineSign() {
			throw new UnsupportedOperationException("test-only engine");
		}

		@Override
		protected boolean engineVerify(byte @NonNull [] sigBytes) {
			throw new UnsupportedOperationException("test-only engine");
		}

		@Override
		@SuppressWarnings("deprecation")
		protected void engineSetParameter(@NonNull String param,
																			@NonNull Object value) {
			throw new UnsupportedOperationException("test-only engine");
		}

		@Override
		@SuppressWarnings("deprecation")
		protected @NonNull Object engineGetParameter(@NonNull String param) {
			throw new UnsupportedOperationException("test-only engine");
		}
	}
}
