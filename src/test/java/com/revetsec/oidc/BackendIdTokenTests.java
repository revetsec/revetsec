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

import com.revetsec.jose.RemoteJwksSource;
import com.revetsec.jose.JwksUnavailableException;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestTls;
import static com.revetsec.testing.TestJwk.Fixture.IDP_SIGNING_RSA_3072;
import static com.revetsec.oidc.BackendIdTokenResult.Reason.*;
import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.oauth.OAuthException;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static com.revetsec.testing.TestJwk.Fixture.IDP_SIGNING_RSA_2048;
import static org.junit.jupiter.api.Assertions.*;

final class BackendIdTokenTests {
	private static final Clock CLOCK = Clock.fixed(Instant.ofEpochSecond(1800000000), ZoneOffset.UTC);
	private static final Duration BUDGET = Duration.ofSeconds(2);
	private static final String GOOGLE = "https://accounts.google.com";
	private static final String APPLE = "https://appleid.apple.com";

	private static @NonNull StaticJwksSource source() {
		String key = TestJwk.withFixture(IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toKeySetJson();
		return StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(key)).getJwks());
	}

	private static @NonNull BackendIdTokenValidator google() {
		return BackendIdTokenValidator.withGoogleWebClientId("web").clock(CLOCK).googleJwksSources(source(), source()).build();
	}

	private static @NonNull String claims(@NonNull String issuer) {
		return "{\"iss\":\"" + issuer + "\",\"sub\":\"CaseSensitive\",\"aud\":[\"web\"],"
				+ "\"nonce\":\"attempt\",\"iat\":1800000000,\"exp\":1800000300";
	}

	private static @NonNull String sign(@NonNull String claims) {
		return TestJws.withAlgorithm(TestJws.Algorithm.RS256).kid("key").payload(claims + "}").sign(IDP_SIGNING_RSA_2048.getPrivateKey());
	}

	private static @NonNull BackendIdentity identity(@NonNull BackendIdTokenValidator validator, @NonNull String claims) {
		return assertInstanceOf(BackendIdTokenResult.Succeeded.class, validator.validateResult(sign(claims), "attempt", BUDGET)).getIdentity();
	}

	@Test void framingLimitsAreCheckedBeforeInvokingTheJwtValidator() {
		var validator = google();
		for (String invalid : List.of("x".repeat(8193), "\u0080")) {
			var refusal = assertInstanceOf(BackendIdTokenResult.Rejected.class,
					validator.validateResult(invalid, "attempt", BUDGET));
			assertEquals(BackendIdTokenResult.Reason.MALFORMED, refusal.getReason());
			assertTrue(refusal.getJoseReason().isEmpty());
		}
		for (String ascii : List.of("x".repeat(8192), "\u007f")) {
			var refusal = assertInstanceOf(BackendIdTokenResult.Rejected.class,
					validator.validateResult(ascii, "attempt", BUDGET));
			assertEquals(BackendIdTokenResult.Reason.MALFORMED, refusal.getReason());
			assertTrue(refusal.getJoseReason().isPresent());
		}
	}

	@Test void exactIssuerAndCanonicalAccount() {
		for (String issuer : List.of(GOOGLE, "accounts.google.com")) {
			BackendIdentity id = identity(google(), claims(issuer) + ",\"azp\":\"web\",\"at_hash\":\"unused\",\"c_hash\":\"unused\"");
			assertEquals(BackendIdentity.Provider.GOOGLE, id.getProvider());
			assertEquals(issuer, id.getIssuer());
			assertEquals(GOOGLE, id.getAccountIssuer());
			assertEquals("CaseSensitive", id.getSubject());
			assertFalse(id.toString().contains(id.getSubject()));
			assertEquals(CLOCK.instant(), id.getIssuedAt());
			assertEquals(CLOCK.instant().plusSeconds(300), id.getExpiresAt());
		}
	}

	@Test void profileAndNonceAreRequired() {
		var google = google();
		var apple = BackendIdTokenValidator.withAppleBundleId("web").clock(CLOCK).jwksSource(source()).build();
		assertEquals(BackendIdentity.Provider.APPLE, identity(apple, claims(APPLE)).getProvider());
		assertEquals(APPLE, identity(apple, claims(APPLE) + ",\"nonce_supported\":true").getAccountIssuer());
		for (String value : List.of("false", "null", "\"true\"", "1"))
			assertInstanceOf(BackendIdTokenResult.Rejected.class, apple.validateResult(sign(claims(APPLE) + ",\"nonce_supported\":" + value), "attempt", BUDGET));
		String valid = claims(GOOGLE);
		var reasons = List.of(ISSUER, ISSUER, PROFILE, PRESENTER, PRESENTER, MALFORMED, RECIPIENT, RECIPIENT,
				NONCE, NONCE, SUBJECT, SUBJECT, TIME, TIME, TIME, PROFILE, JOSE).iterator();
		for (String bad : List.of(claims(APPLE), claims(GOOGLE + "/"), valid + ",\"events\":null",
				valid + ",\"azp\":null", valid + ",\"azp\":\"other\"", valid + ",\"nonce\":\"attempt\"",
				valid.replace("[\"web\"]", "[\"web\",\"web\"]"), valid.replace("[\"web\"]", "[\"web\",\"other\"]"),
				valid.replace("attempt", "Attempt"), valid.replace("attempt", "a".repeat(1025)),
				valid.replace("CaseSensitive", "a b"), valid.replace("CaseSensitive", "s".repeat(256)),
				valid.replace("1800000300","1800000000"), valid.replace("1800000000","1800000061"),
				valid + ",\"nbf\":1800000061", valid.replace("\"nonce\"", "\"unused\""), valid + ",\"cnf\":{}")) {
			var failure = assertInstanceOf(BackendIdTokenResult.Rejected.class, google.validateResult(sign(bad), "attempt", BUDGET));
			assertEquals(reasons.next(), failure.getReason(), () -> failure.getJoseReason().toString());
			assertFalse(failure.toString().contains("attempt"));
		}
		var domain = BackendIdTokenValidator.withGoogleWebClientId("web").clock(CLOCK)
				.googleJwksSources(source(), source()).hostedDomain("example.org").build();
		identity(domain, valid + ",\"hd\":\"example.org\"");
		assertInstanceOf(BackendIdTokenResult.Rejected.class, domain.validateResult(sign(valid + ",\"email\":\"a@example.org\""), "attempt", BUDGET));
	}

	@Test void profileLimitsPreserveExactTextAndRejectOnePastTheBoundary() {
		var validator = google();
		for (String value : List.of("!", "~", "x".repeat(1024))) {
			assertNotNull(BackendIdTokenValidator.withAppleBundleId(value));
			assertNotNull(BackendIdTokenValidator.withGoogleWebClientId(value));
		}
		for (String value : List.of("", "x y", "\u007f", "x".repeat(1025)))
			assertThrows(IllegalArgumentException.class, () -> BackendIdTokenValidator.withGoogleWebClientId(value));
		var nonce = "q".repeat(1024);
		String subject = "!" + "x".repeat(253) + "~";
		var input = claims(GOOGLE).replace("CaseSensitive", subject).replace("attempt", nonce);
		var identity = assertInstanceOf(BackendIdTokenResult.Succeeded.class,
				validator.validateResult(sign(input), nonce, Duration.ofMinutes(2))).getIdentity();
		assertEquals(subject, identity.getSubject());
		var rejected = assertInstanceOf(BackendIdTokenResult.Rejected.class, validator.validateResult(sign(input), "a", BUDGET));
		assertEquals(BackendIdTokenResult.Reason.NONCE, rejected.getReason());
		assertTrue(rejected.getJoseReason().isEmpty());
		for (String malformed : List.of("x".repeat(8193), "é", "\u007f"))
			assertEquals(BackendIdTokenResult.Reason.MALFORMED, assertInstanceOf(BackendIdTokenResult.Rejected.class,
					validator.validateResult(malformed, "expected", BUDGET)).getReason());
		var google = BackendIdTokenValidator.withGoogleWebClientId("client").hostedDomain("example.org");
		assertFalse(google.toString().contains("example.org"));
		assertFalse(google.hostedDomain(null).build().toString().contains("client"));
		assertFalse(BackendIdTokenValidator.withAppleBundleId("bundle").toString().contains("bundle"));
	}

	@Test void configurationAndBudgets() {
		var source = source();
		var builder = BackendIdTokenValidator.withGoogleWebClientId("web");
		assertThrows(IllegalArgumentException.class, () -> builder.googleJwksSources(source, source));
		assertThrows(IllegalArgumentException.class, () -> builder.googleJwksSources(null, source));
		assertThrows(IllegalArgumentException.class, () -> builder.googleJwksSources(source, null));
		assertNotNull(builder.googleJwksSources(null, null).build());
		assertNotNull(BackendIdTokenValidator.fromAppleBundleId("com.example.app"));
		assertNotNull(BackendIdTokenValidator.fromGoogleWebClientId("web"));
		var validator = google();
		for (String value : List.of("", "x".repeat(1025), "\ud800"))
			assertThrows(IllegalArgumentException.class, () -> validator.validateResult("abc", value, BUDGET));
		for (Duration value : List.of(Duration.ZERO, Duration.ofSeconds(121)))
			assertThrows(IllegalArgumentException.class, () -> validator.validateResult("abc", "attempt", value));
		String token = sign(claims("accounts.google.com"));
		Thread.currentThread().interrupt();
		try {
			assertEquals(OAuthException.Reason.INTERRUPTED, assertThrows(OAuthException.class,
					() -> validator.validateResult(token, "attempt", BUDGET)).getReason());
			assertTrue(Thread.currentThread().isInterrupted());
		} finally {
			Thread.interrupted();
		}
	}

	@Test void missingClaimsAndExactNonce() {
		var google = google();
		String valid = claims(GOOGLE);
		for (String field : List.of("iss", "aud", "exp")) {
			var rejected = assertInstanceOf(BackendIdTokenResult.Rejected.class,
					google.validateResult(sign(valid.replace("\"" + field + "\"", "\"missing\"")), "attempt", BUDGET));
			assertEquals(PROFILE, rejected.getReason(), field);
		}
		assertEquals(SUBJECT, assertInstanceOf(BackendIdTokenResult.Rejected.class,
				google.validateResult(sign(valid.replace("CaseSensitive", "")), "attempt", BUDGET)).getReason());
		String hashed = OidcSessionReference.digest("attempt");
		assertEquals(NONCE, assertInstanceOf(BackendIdTokenResult.Rejected.class,
				google.validateResult(sign(valid.replace("attempt", hashed)), "attempt", BUDGET)).getReason());
		assertInstanceOf(BackendIdTokenResult.Succeeded.class, google.validateResult(sign(valid.replace("attempt", hashed)), hashed, BUDGET));
		var typed = TestJws.withAlgorithm(TestJws.Algorithm.RS256).kid("key").typ("at+jwt").payload(valid + "}").sign(IDP_SIGNING_RSA_2048.getPrivateKey());
		assertInstanceOf(BackendIdTokenResult.Rejected.class, google.validateResult(typed, "attempt", BUDGET));
	}

	@Test void remoteKeyRotationRemovalCooldownAndNoStaleSuccess() throws Exception {
		try (var server = TestHttpsServer.start()) {
			String first = TestJwk.withFixture(IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toKeySetJson();
			String second = TestJwk.withFixture(IDP_SIGNING_RSA_3072).kid("next").alg("RS256").toKeySetJson();
			var time = TestClock.fromInstant(CLOCK.instant());
			var source = RemoteJwksSource.withUri(server.uri("/keys")).httpClient(TestTls.httpClient()).clock(time)
					.maximumStaleness(Duration.ZERO).build();
			var validator = BackendIdTokenValidator.withAppleBundleId("web").jwksSource(source).clock(time).build();
			server.script("/keys", TestHttpsServer.Script.fromSequence(List.of(TestHttpsServer.Response.fromJwks(first, "max-age=60"),
					TestHttpsServer.Response.fromJwks(second, "max-age=60"), TestHttpsServer.Response.fromStatus(503))));
			identity(validator, claims(APPLE));
			time.advance(Duration.ofSeconds(31));
			String rotated = TestJws.withAlgorithm(TestJws.Algorithm.RS256).kid("next").payload(claims(APPLE) + "}").sign(IDP_SIGNING_RSA_3072.getPrivateKey());
			assertInstanceOf(BackendIdTokenResult.Succeeded.class, validator.validateResult(rotated, "attempt", BUDGET));
			for (int i = 0; i < 2; i++)
				assertInstanceOf(BackendIdTokenResult.Rejected.class, validator.validateResult(sign(claims(APPLE)), "attempt", BUDGET));
			assertEquals(2, server.getHitCount("/keys"));
			time.advance(Duration.ofSeconds(61));
			assertThrows(JwksUnavailableException.class, () -> validator.validateResult(rotated, "attempt", BUDGET));
			assertEquals(3, server.getHitCount("/keys"));
		}
	}
}
