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

import org.jspecify.annotations.NonNull;

import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.jose.*;
import com.revetsec.oauth.*;
import com.revetsec.testing.*;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws.Algorithm;
import com.revetsec.json.*;
import org.junit.jupiter.api.*;
import org.jspecify.annotations.Nullable;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.Consumer;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;

final class OidcUserInfoTests {
	private static final URI CALLBACK = URI.create("https://rp.example/callback");
	private static final Instant NOW = Instant.parse("2026-09-29T12:00:00Z");
	private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
	private static final String ACCESS = "TEST-ONLY-userinfo-access";
	private static final String REFRESH = "TEST-ONLY-userinfo-refresh";
	private static final String SUBJECT = "TEST-ONLY-userinfo-subject";
	private static final String EMAIL = "TEST-ONLY-email@example.test";
	private static final String DISCOVERY = "/.well-known/openid-configuration";

	@Test
	void jsonUsesHeaderOnlyExactSubjectNoResultCacheAndNoDistributedClaimResolution() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			List<String> events = new ArrayList<>();
			OidcClient client = builder(server).observer(new OidcObserver() {
				@Override public void willRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri) { if (endpoint == OAuthEndpoint.USERINFO) { events.add(uri.toString()); throw new IllegalStateException("ignored hook"); } }
				@Override public void didFetchUserInfo(@NonNull Boolean signed) { events.add("success:" + signed); throw new IllegalStateException("ignored hook"); }
			}).build();
			OidcAuthentication authentication = authenticate(server, client, ACCESS, 300);
			respond(server, 200, "application/json; charset=UTF-8", "{\"sub\":" + JsonText.string(SUBJECT) + ",\"email\":" + JsonText.string(EMAIL) + ",\"email_verified\":true,\"_claim_names\":{\"phone_number\":\"src\"},\"_claim_sources\":{\"src\":{\"endpoint\":" + JsonText.string(server.uri("/private").toString()) + "}}}");
			OidcUserInfo result = assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(authentication)).getUserInfo(); assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(authentication)).getUserInfo();
			assertEquals(server.getBaseUri().toString(), result.getIssuer()); assertEquals(SUBJECT, result.getSubject());
			assertEquals(EMAIL, assertInstanceOf(JsonString.class, result.getClaims().find("email").orElseThrow()).getValue()); assertTrue(assertInstanceOf(JsonBoolean.class, result.getClaims().find("email_verified").orElseThrow()).getValue()); assertFalse(result.isSigned());
			assertTrue(result.getClaims().toJson().contains(EMAIL)); assertRedacted(result.toString() + events);
			assertEquals(List.of(server.uri("/userinfo").toString(), "success:false", server.uri("/userinfo").toString(), "success:false"), events);
			assertEquals(2, server.getHitCount("/userinfo")); assertEquals(0, server.getHitCount("/private")); assertEquals(0, server.getHitCount("/jwks"));
			for (TestHttpsServer.RecordedRequest request : server.getRequests("/userinfo")) {
				assertEquals("GET", request.getMethod()); assertEquals(Optional.of("Bearer " + ACCESS), request.getHeader("Authorization"));
				assertNull(request.getUri().getRawQuery()); assertEquals(0, request.getBody().length);
			}
		}
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> userInfoSubjectAcceptsTheExactAsciiBounds() {
		return Stream.of("s".repeat(255), "\u007f", "s".repeat(254) + "\u007f")
				.map(subject -> DynamicTest.dynamicTest("ASCII subject length " + subject.length(), () -> {
					byte[] body = ("{\"sub\":" + JsonText.string(subject) + "}").getBytes(StandardCharsets.UTF_8);
					assertEquals(subject, UserInfoValidator.json(body, subject).find("sub").map(value -> ((com.revetsec.json.JsonString) value).getValue()).orElseThrow());
				}));
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> malformedOrMismatchedJsonNeverReleasesClaims() {
		record Case(@NonNull String body, OidcValidationException.@NonNull Reason reason) { }
		List<Case> cases = new ArrayList<>();
		for (String body : List.of("{}", "{\"sub\":null}", "{\"sub\":1}", "{\"sub\":[]}", "{\"sub\":\"\"}", "{\"sub\":\"é\"}", "{\"sub\":" + JsonText.string("s".repeat(256)) + "}", "[]", "null", "{", "{\"sub\":" + JsonText.string(SUBJECT) + ",\"sub\":" + JsonText.string(SUBJECT) + "}")) cases.add(new Case(body, OidcValidationException.Reason.USERINFO_MALFORMED));
		cases.add(new Case("{\"sub\":\"other\",\"secret\":" + JsonText.string(ACCESS) + "}", OidcValidationException.Reason.USERINFO_SUBJECT_MISMATCH));
		cases.add(new Case("{\"sub\":" + JsonText.string(SUBJECT.toUpperCase(Locale.ROOT)) + "}", OidcValidationException.Reason.USERINFO_SUBJECT_MISMATCH));
		return java.util.stream.IntStream.range(0, cases.size()).mapToObj(i -> DynamicTest.dynamicTest("JSON " + i, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				AtomicReference<OidcValidationException> observed = new AtomicReference<>(); AtomicInteger success = new AtomicInteger();
				OidcClient client = builder(server).observer(new OidcObserver() {
					@Override public void didRejectUserInfo(@NonNull OidcValidationException failure) { observed.set(failure); throw new IllegalStateException(ACCESS); }
					@Override public void didFetchUserInfo(@NonNull Boolean signed) { success.incrementAndGet(); }
				}).build(); OidcAuthentication authentication = authenticate(server, client, ACCESS, 300);
				Case test = cases.get(i); respond(server, 200, "application/json", test.body());
				OidcUserInfoResult.Rejected failure = assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(authentication));
				assertEquals(test.reason(), failure.getReason()); assertEquals(failure.getReason(),java.util.Objects.requireNonNull(observed.get()).getReason()); assertEquals(0, success.get());
				assertSafeFailure(failure);
				respond(server, 200, "application/json", json()); assertEquals(SUBJECT, assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(authentication)).getUserInfo().getSubject());
				assertEquals(2, server.getHitCount("/userinfo"));
			}
		}));
	}

	@Test
	void optionalClaimsPreservePresentJsonTypesAndUtf8IsStrict() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server).build(); OidcAuthentication auth = authenticate(server, client, ACCESS, 300);
			for (String value : List.of("\"true\"", "1", "null", "{}", "[]")) {
				respond(server, 200, "application/json", "{\"sub\":" + JsonText.string(SUBJECT) + ",\"email\":1,\"email_verified\":" + value + "}");
				OidcUserInfo result = assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(auth)).getUserInfo(); assertEquals(1L, assertInstanceOf(JsonNumber.class, result.getClaims().find("email").orElseThrow()).getLongValueExact().orElseThrow()); assertEquals(value, result.getClaims().find("email_verified").orElseThrow().toJson());
			}
			server.script("/userinfo", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200).header("Content-Type", "application/json").body(new byte[]{(byte) 0xc0, (byte) 0xaf}).build()));
			assertEquals(OidcValidationException.Reason.USERINFO_MALFORMED, assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(auth)).getReason());
		}
	}

	@Test
	void signedUserInfoRequiresIssuerAndAudienceButDatesAreOptionalOnlyInThisProfile() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).trustedAudiences(Set.of("trusted")).build();
			OidcAuthentication auth = authenticate(server, client, ACCESS, 300);
			Map<String,String> claims = claims(server); String compact = sign(claims, false);
			respond(server, 200, "application/jwt", compact);
			OidcUserInfo result = assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(auth)).getUserInfo(); assertTrue(result.isSigned()); assertEquals(SUBJECT, result.getSubject()); assertRedacted(result.toString());
			JwtValidator ordinary = JwtValidator.withIssuer(server.getBaseUri().toString()).expectedAudiences(Set.of("client")).jwksSource(keys()).clock(CLOCK).build();
			assertEquals(JoseException.Reason.MISSING_CLAIM, assertInstanceOf(JwtValidationResult.Rejected.class, ordinary.validateResult(compact)).getReason());
			claims.put("aud", "[\"client\",\"trusted\"]"); claims.put("exp", Long.toString(NOW.plusSeconds(60).getEpochSecond())); claims.put("iat", Long.toString(NOW.getEpochSecond()));
			respond(server, 200, "application/jwt; charset=utf-8", sign(claims, false)); assertEquals(SUBJECT, assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(auth)).getUserInfo().getSubject());
		}
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> rejectsSignedClaimAndSignatureFailuresWithSafeOidcAndJoseReasons() {
		record Case(@NonNull String name, OidcValidationException.@NonNull Reason reason, @NonNull Consumer<@NonNull Map<@NonNull String,@NonNull String>> change) { }
		return Stream.of(
			new Case("signature", OidcValidationException.Reason.USERINFO_SIGNATURE_INVALID, c -> {}),
			new Case("issuer absent", OidcValidationException.Reason.MISSING_CLAIM, c -> c.remove("iss")),
			new Case("aud absent", OidcValidationException.Reason.MISSING_CLAIM, c -> c.remove("aud")),
			new Case("subject absent", OidcValidationException.Reason.MISSING_CLAIM, c -> c.remove("sub")),
			new Case("issuer changed", OidcValidationException.Reason.ISSUER_MISMATCH, c -> c.put("iss", "\"https://attacker.example\"")),
			new Case("issuer slash", OidcValidationException.Reason.ISSUER_MISMATCH, c -> { String issuer = Objects.requireNonNull(c.get("iss")); c.put("iss", JsonText.string(issuer.substring(1, issuer.length()-1) + "/")); }),
			new Case("aud changed", OidcValidationException.Reason.AUDIENCE_MISMATCH, c -> c.put("aud", "\"other\"")),
			new Case("untrusted extra", OidcValidationException.Reason.UNTRUSTED_AUDIENCE, c -> c.put("aud", "[\"client\",\"other\"]")),
			new Case("subject changed", OidcValidationException.Reason.USERINFO_SUBJECT_MISMATCH, c -> c.put("sub", "\"other\"")),
			new Case("expired", OidcValidationException.Reason.EXPIRED, c -> c.put("exp", Long.toString(NOW.getEpochSecond()))),
			new Case("issued future", OidcValidationException.Reason.ISSUED_IN_FUTURE, c -> c.put("iat", Long.toString(NOW.plusSeconds(1).getEpochSecond()))),
			new Case("not yet", OidcValidationException.Reason.NOT_YET_VALID, c -> c.put("nbf", Long.toString(NOW.plusSeconds(1).getEpochSecond()))),
			new Case("bad exp", OidcValidationException.Reason.USERINFO_MALFORMED, c -> c.put("exp", "\"future\"")),
			new Case("bad iat", OidcValidationException.Reason.USERINFO_MALFORMED, c -> c.put("iat", "null")),
			new Case("bad aud", OidcValidationException.Reason.USERINFO_MALFORMED, c -> c.put("aud", "1")))
		.map(test -> DynamicTest.dynamicTest(test.name(), () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				OidcClient client = builder(server).clockSkew(Duration.ZERO).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).build(); OidcAuthentication auth = authenticate(server, client, ACCESS, 300);
				Map<String,String> claims = claims(server); test.change().accept(claims); String compact = sign(claims, test.name().equals("signature")); respond(server, 200, "application/jwt", compact);
				OidcUserInfoResult.Rejected failure = assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(auth)); assertEquals(test.reason(), failure.getReason());
				if (!Set.of("subject changed", "untrusted extra").contains(test.name())) assertTrue(failure.getJoseReason().isPresent());
				assertSafeFailure(failure); assertRedacted(failure.toString() + failure.getJoseReason()); assertFalse(failure.toString().contains(compact)); assertEquals(0, server.getHitCount("/jwks"));
			}
		}));
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> rejectsRemoteHeaderAndWrongAlgorithmBeforeKeyIo() {
		return Stream.of("at+jwt", "jwk", "crit", "none", "wrong alg", "JWE").map(name -> DynamicTest.dynamicTest(name, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300);
				OidcClient client = builder(server).jwksSource(null).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).build();
				TestJws.Builder token = TestJws.withAlgorithm(Algorithm.RS256).kid("key").payload(JsonText.object(new ArrayList<>(claims(server).entrySet())));
				switch (name) {
					case "at+jwt" -> token.typ("at+jwt"); case "jwk" -> token.headerMember("jwk", TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).toJson());
					case "crit" -> token.headerMember("crit", "[\"extension\"]").headerMember("extension", "true");
					case "none" -> token.alg("none"); case "wrong alg" -> token.alg("ES256"); default -> { }
				}
				String compact = token.sign(Fixture.IDP_SIGNING_RSA_2048.getPrivateKey()); if (name.equals("JWE")) compact += ".e30.e30";
				respond(server, 200, "application/jwt", compact); OidcUserInfoResult.Rejected failure = assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(auth));
				assertTrue(failure.getJoseReason().isPresent()); assertEquals(0, server.getHitCount("/jwks")); assertRedacted(failure.toString());
			}
		}));
	}

	@Test
	void configuredFormatsCannotDowngradeAndUnexpectedMediaRedirectAndLargeBodyAreRejected() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient jsonClient = builder(server).build(); OidcClient signedClient = builder(server).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).build();
			OidcAuthentication auth = authenticate(server, jsonClient, ACCESS, 300);
			respond(server, 200, "application/jwt", sign(claims(server), false)); assertEquals(OidcValidationException.Reason.USERINFO_FORMAT_MISMATCH, assertInstanceOf(OidcUserInfoResult.Rejected.class, jsonClient.fetchUserInfoResult(auth)).getReason());
			respond(server, 200, "application/json", json()); assertEquals(OidcValidationException.Reason.USERINFO_FORMAT_MISMATCH, assertInstanceOf(OidcUserInfoResult.Rejected.class, signedClient.fetchUserInfoResult(auth)).getReason());
			for (String media : List.of("text/plain", "application/json; charset=iso-8859-1; charset=iso-8859-1")) {
				respond(server, 200, media, json()); assertEquals(OAuthException.Reason.UNEXPECTED_CONTENT_TYPE, assertThrows(OAuthException.class, () -> jsonClient.fetchUserInfoResult(auth)).getReason());
			}
			// A charset label is ignored on JSON and still checked on a signed response.
			respond(server, 200, "application/json; charset=iso-8859-1", json()); assertEquals(SUBJECT, assertInstanceOf(OidcUserInfoResult.Succeeded.class, jsonClient.fetchUserInfoResult(auth)).getUserInfo().getSubject());
			respond(server, 200, "application/jwt; charset=iso-8859-1", sign(claims(server), false)); assertEquals(OAuthException.Reason.UNEXPECTED_CONTENT_TYPE, assertThrows(OAuthException.class, () -> signedClient.fetchUserInfoResult(auth)).getReason());
			server.script("/userinfo", TestHttpsServer.Script.fromRedirect(302, server.uri("/attack").toString()));
			assertEquals(OAuthException.Reason.REDIRECT_NOT_FOLLOWED, assertThrows(OAuthException.class, () -> jsonClient.fetchUserInfoResult(auth)).getReason()); assertEquals(0, server.getHitCount("/attack"));
			respond(server, 200, "application/json", " ".repeat(256 * 1024 + 1)); assertEquals(OAuthException.Reason.TOO_LARGE, assertThrows(OAuthException.class, () -> jsonClient.fetchUserInfoResult(auth)).getReason());
		}
	}

	@Test
	void differentIssuerOrClientRejectsBeforeLazyDiscoveryEvenWithTrustedAudience() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300);
			for (OidcClient client : List.of(lazy(server).clientId("other").trustedAudiences(Set.of("client")).build(), OidcClient.withIssuer(server.uri("/other-issuer").toString()).clientId("client").redirectUri(CALLBACK).httpClient(TestTls.httpClient()).clock(CLOCK).build())) {
				assertEquals(OidcValidationException.Reason.USERINFO_AUTHENTICATION_MISMATCH, assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(auth)).getReason());
			}
			assertEquals(1, server.getRequests().size());
		}
	}

	@Test
	void requestObserverCannotSendATokenThatExpiresDuringPreparation() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestClock clock = TestClock.fromInstant(NOW);
			OidcClient client = builder(server).clock(clock).observer(new OidcObserver() {
				@Override public void willRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri) {
					if (endpoint == OAuthEndpoint.USERINFO) clock.advance(Duration.ofMinutes(5));
				}
			}).build();
			OidcAuthentication authentication = authenticate(server, client, ACCESS, 300);
			respond(server, 200, "application/json", json());
			var refused = assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(authentication));
			assertEquals(OidcValidationException.Reason.USERINFO_ACCESS_TOKEN_EXPIRED, refused.getReason());
			assertEquals(0, server.getHitCount("/userinfo"));
		}
	}

	@Test
	void originalAndRefreshedUserInfoTokensExpireOnElapsedTimeWithAFixedClock() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server).clock(CLOCK).build();
			OidcAuthentication auth = authenticate(server, client, ACCESS, 1);
			server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
					"{\"access_token\":\"TEST-ONLY-refreshed\",\"token_type\":\"Bearer\",\"expires_in\":1}")));
			OidcRefresh refreshed = assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(
					auth.getTokens().getRefreshToken().orElseThrow(), auth.getSessionReference())).getRefresh();
			TimeUnit.SECONDS.sleep(1);
			assertEquals(NOW, CLOCK.instant());
			respond(server, 200, "application/json", json());
			for (var result : List.of(client.fetchUserInfoResult(auth), client.fetchUserInfoResult(refreshed)))
				assertEquals(OidcValidationException.Reason.USERINFO_ACCESS_TOKEN_EXPIRED,
						assertInstanceOf(OidcUserInfoResult.Rejected.class, result).getReason());
			assertEquals(0, server.getHitCount("/userinfo"));
		}
	}

	@Test
	void unsafeAndExpiredAccessTokenRejectBeforeDiscoveryAndExpiryIsRecheckedAfterDiscovery() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcAuthentication unsafe = authenticate(server, builder(server).build(), "TEST-ONLY access invalid", 300);
			assertEquals(OidcValidationException.Reason.USERINFO_ACCESS_TOKEN_INVALID, assertInstanceOf(OidcUserInfoResult.Rejected.class, lazy(server).build().fetchUserInfoResult(unsafe)).getReason());
			TestClock clock = TestClock.fromInstant(NOW); OidcAuthentication expired = authenticate(server, builder(server).clock(clock).build(), ACCESS, 1); clock.advance(Duration.ofSeconds(1));
			assertEquals(OidcValidationException.Reason.USERINFO_ACCESS_TOKEN_EXPIRED, assertInstanceOf(OidcUserInfoResult.Rejected.class, lazy(server).clock(clock).build().fetchUserInfoResult(expired)).getReason()); assertEquals(0, server.getHitCount(DISCOVERY));
			TestClock advancing = TestClock.fromInstant(NOW); OidcAuthentication fresh = authenticate(server, builder(server).clock(advancing).build(), ACCESS, 1); discovery(server, null);
			OidcClient client = lazy(server).clock(advancing).observer(new OidcObserver() {
				@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri, @NonNull Integer status, @NonNull Duration elapsed) { if (endpoint == OAuthEndpoint.METADATA) advancing.advance(Duration.ofSeconds(1)); }
			}).build();
			assertEquals(OidcValidationException.Reason.USERINFO_ACCESS_TOKEN_EXPIRED, assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(fresh)).getReason()); assertEquals(1, server.getHitCount(DISCOVERY)); assertEquals(0, server.getHitCount("/userinfo"));
		}
	}

	@Test
	void missingEndpointAndAlgorithmCapabilityAreCheckedBeforeCredentialIo() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300);
			OidcProviderMetadata without = metadata(server).userInfoEndpoint(null).build();
			OidcClient missing = OidcClient.withProviderMetadata(without).clientId("client").redirectUri(CALLBACK).jwksSource(keys()).httpClient(TestTls.httpClient()).clock(CLOCK).build();
			assertEquals(OidcValidationException.Reason.USERINFO_ENDPOINT_UNAVAILABLE, assertInstanceOf(OidcUserInfoResult.Rejected.class, missing.fetchUserInfoResult(auth)).getReason());
			for (JwsAlgorithm algorithm : List.of(JwsAlgorithm.HS256, JwsAlgorithm.HS384, JwsAlgorithm.HS512)) assertThrows(IllegalArgumentException.class, () -> builder(server).userInfoSignedResponseAlgorithm(algorithm).build());
			OidcProviderMetadata restricted = metadata(server).userInfoSigningAlgValuesSupported(Set.of("ES256")).build();
			assertThrows(IllegalArgumentException.class, () -> OidcClient.withProviderMetadata(restricted).clientId("client").redirectUri(CALLBACK).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).jwksSource(keys()).build());
			discovery(server, "[\"ES256\"]"); assertEquals(OAuthException.Reason.USERINFO_ALGORITHM_UNSUPPORTED, assertThrows(OAuthException.class, () -> lazy(server).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).build().fetchUserInfoResult(auth)).getReason());
			assertEquals(0, server.getHitCount("/userinfo"));
			OidcClient restored = builder(server).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).userInfoSignedResponseAlgorithm(null).build(); respond(server, 200, "application/json", json()); assertFalse(assertInstanceOf(OidcUserInfoResult.Succeeded.class, restored.fetchUserInfoResult(auth)).getUserInfo().isSigned());
		}
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> malformedAdvertisedUserInfoAlgorithmsHaveNoDefaults() {
		return Stream.of("null", "[1]", "[\"\"]", "\"RS256\"").map(value -> DynamicTest.dynamicTest(value, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300); discovery(server, value);
				assertEquals(OAuthException.Reason.DOCUMENT_MALFORMED, assertThrows(OAuthException.class, () -> lazy(server).build().fetchUserInfoResult(auth)).getReason()); assertEquals(0, server.getHitCount("/userinfo"));
			}
		}));
	}

	@Test
	void anEmptyAdvertisedUserInfoAlgorithmListCountsAsAbsentAndKeyLocationsAreIgnored() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300); discovery(server, "[]");
			OidcClient client = lazy(server).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).build();
			TestJws.Builder token = TestJws.withAlgorithm(Algorithm.RS256).kid("key").headerMember("jku", JsonText.string(server.uri("/attack").toString()))
					.payload(JsonText.object(new ArrayList<>(claims(server).entrySet())));
			respond(server, 200, "application/jwt", token.sign(Fixture.IDP_SIGNING_RSA_2048.getPrivateKey()));
			assertTrue(assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(auth)).getUserInfo().isSigned());
			respond(server, 200, "application/jwt", token.sign(Fixture.NEGATIVE_ATTACKER_RSA_2048.getPrivateKey()));
			assertEquals(Optional.of(JoseException.Reason.SIGNATURE_MISMATCH), assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(auth)).getJoseReason());
			assertEquals(0, server.getHitCount("/attack"));
		}
	}

	@Test
	void signedUserInfoResolvesRemoteKeysAfterGetAndUsesPostLookupClock() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300); TestClock clock = TestClock.fromInstant(NOW);
			server.script("/jwks", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJwks(keyJson())));
			OidcClient client = builder(server).jwksSource(null).clock(clock).clockSkew(Duration.ZERO).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).observer(new OidcObserver() {
				@Override public void didFetchJwks(@NonNull URI uri, @NonNull Integer usable, @NonNull Integer skipped, @NonNull Duration ttl, @NonNull Duration elapsed) { clock.advance(Duration.ofSeconds(2)); }
			}).build();
			Map<String,String> claims = claims(server); claims.put("exp", Long.toString(NOW.plusSeconds(1).getEpochSecond())); respond(server, 200, "application/jwt", sign(claims, false));
			assertEquals(OidcValidationException.Reason.EXPIRED, assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(auth)).getReason());
			assertEquals(List.of("/token", "/userinfo", "/jwks"), server.getRequests().stream().map(TestHttpsServer.RecordedRequest::getPath).toList());
		}
	}

	@Test
	void clockOutagesBeforeSubmissionAndDuringSignedValidationAreCauseFree() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300);
			AtomicBoolean unavailable = new AtomicBoolean(true);
			InstantSource time = () -> {
				if (unavailable.get()) throw new IllegalStateException(ACCESS);
				return NOW;
			};
			OidcClient client = builder(server).clock(time.withZone(ZoneOffset.UTC))
					.userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).observer(new OidcObserver() {
						@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri,
								@NonNull Integer status, @NonNull Duration elapsed) {
							if (endpoint == OAuthEndpoint.USERINFO) unavailable.set(true);
						}
					}).build();
			respond(server, 200, "application/jwt", sign(claims(server), false));
			for (int gets : List.of(0, 1)) {
				OAuthConfigurationException failure = assertThrows(OAuthConfigurationException.class,
						() -> client.fetchUserInfoResult(auth));
				assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE, failure.getReason());
				assertSafeFailure(failure);
				assertEquals(gets, server.getHitCount("/userinfo"));
				unavailable.set(false);
			}
		}
	}

	@Test
	void exactIssuerUserInfoHonorsTheDeadlineAtSignedValidationAndInterruptAtHandoff() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300);
			AtomicBoolean verifying = new AtomicBoolean();
			AtomicInteger published = new AtomicInteger();
			InstantSource time = () -> {
				if (verifying.get()) pause();
				return NOW;
			};
			OidcClient signedClient = builder(server).clock(time.withZone(ZoneOffset.UTC))
					.requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1))
					.userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).observer(new OidcObserver() {
						@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri,
								@NonNull Integer status, @NonNull Duration elapsed) {
							if (endpoint == OAuthEndpoint.USERINFO) verifying.set(true);
						}
						@Override public void didFetchUserInfo(@NonNull Boolean signed) { published.incrementAndGet(); }
					}).build();
			respond(server, 200, "application/jwt", sign(claims(server), false));
			assertEquals(OAuthException.Reason.NETWORK_FAILURE, assertThrows(OAuthTransportException.class,
					() -> signedClient.fetchUserInfoResult(auth)).getReason());
			assertEquals(0, published.get());

			OidcClient jsonClient = builder(server).observer(new OidcObserver() {
				@Override public void didFetchUserInfo(@NonNull Boolean signed) { Thread.currentThread().interrupt(); }
			}).build();
			respond(server, 200, "application/json", json());
			try {
				assertEquals(OAuthException.Reason.INTERRUPTED, assertThrows(OAuthTransportException.class,
						() -> jsonClient.fetchUserInfoResult(auth)).getReason());
				assertTrue(Thread.currentThread().isInterrupted());
			} finally { Thread.interrupted(); }
			assertEquals(2, server.getHitCount("/userinfo"));
		}
	}

	@Test
	void deadlineSpentOnUserInfoCannotStartNewSigningKeyBudget() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300); respond(server, 200, "application/jwt", sign(claims(server), false));
			OidcClient client = builder(server).jwksSource(null).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1)).observer(new OidcObserver() {
				@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri, @NonNull Integer status, @NonNull Duration elapsed) { if (endpoint == OAuthEndpoint.USERINFO) pause(); }
			}).build();
			assertThrows(JwksUnavailableException.class, () -> client.fetchUserInfoResult(auth)); assertEquals(0, server.getHitCount("/jwks")); assertEquals(1, server.getHitCount("/userinfo"));
		}
	}

	@Test
	void deadlineSpentOnDiscoveryCannotSendBearerHeader() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300); discovery(server, null);
			OidcClient client = lazy(server).requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1)).observer(new OidcObserver() {
				@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri, @NonNull Integer status, @NonNull Duration elapsed) { if (endpoint == OAuthEndpoint.METADATA) pause(); }
			}).build();
			assertEquals(OAuthException.Reason.NETWORK_FAILURE, assertThrows(OAuthException.class, () -> client.fetchUserInfoResult(auth)).getReason()); assertEquals(0, server.getHitCount("/userinfo"));
		}
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> endpointStatusProseAndChallengesAreNotRetainedAndTransientFailuresAreBounded() {
		return Stream.of(401, 403, 429, 503).map(status -> DynamicTest.dynamicTest("HTTP " + status, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				OidcClient client = builder(server).build(); OidcAuthentication auth = authenticate(server, client, ACCESS, 300);
				server.script("/userinfo", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(status).header("Content-Type", "application/json").header("Retry-After", "10").header("WWW-Authenticate", "Bearer error_description=\"" + ACCESS + "\"").body("{\"secret\":" + JsonText.string(REFRESH) + "}").build()));
				if (status == 429) {
					OAuthErrorResponseException failure = assertThrows(OAuthErrorResponseException.class, () -> client.fetchUserInfoResult(auth));
					assertEquals(status, failure.getStatus()); assertEquals(Optional.of(Duration.ofSeconds(10)), failure.getRetryAfter());
					assertNull(failure.getCause()); assertRedacted(failure.toString());
					respond(server, 200, "application/json", json());
					OAuthErrorResponseException cached = assertThrows(OAuthErrorResponseException.class, () -> client.fetchUserInfoResult(auth));
					assertNotSame(failure, cached); assertEquals(failure.getStatus(), cached.getStatus());
					assertEquals(1, server.getHitCount("/userinfo"));
				} else if (status == 503) {
					OAuthErrorResponseException failure = null;
					for (int call = 0; call < 3; call++) {
						failure = assertThrows(OAuthErrorResponseException.class, () -> client.fetchUserInfoResult(auth));
						assertEquals(status, failure.getStatus()); assertEquals(Optional.of(Duration.ofSeconds(10)), failure.getRetryAfter());
					}
					assertEquals(3, server.getHitCount("/userinfo")); respond(server, 200, "application/json", json());
					OAuthErrorResponseException cached = assertThrows(OAuthErrorResponseException.class, () -> client.fetchUserInfoResult(auth));
					assertNotSame(failure, cached); assertEquals(status, cached.getStatus()); assertEquals(3, server.getHitCount("/userinfo"));
				} else {
					OidcUserInfoResult.RejectedEndpoint rejected = assertInstanceOf(OidcUserInfoResult.RejectedEndpoint.class, client.fetchUserInfoResult(auth));
					assertEquals(status, rejected.getStatus()); assertEquals(OAuthEndpointError.UNRECOGNIZED, rejected.getError());
					assertRedacted(rejected.toString()); respond(server, 200, "application/json", json());
					assertEquals(SUBJECT, assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(auth)).getUserInfo().getSubject());
					assertEquals(2, server.getHitCount("/userinfo"));
				}
			}
		}));
	}

	@Test
	void successfulUserInfoRecoveryClearsBackoffForFollowingRequests() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcAuthentication auth = authenticate(server, builder(server).build(), ACCESS, 300);
			AtomicLong nanos = new AtomicLong();
			UserInfoAttemptGate gate = new UserInfoAttemptGate(Duration.ofSeconds(1), nanos::get);
			UserInfoEndpoint endpoint = new UserInfoEndpoint(com.revetsec.internal.http.HttpExchange.fromHttpClient(
					TestTls.httpClient(), com.revetsec.OutboundUriPolicy.defaultInstance(), false), Duration.ofSeconds(10), CLOCK,
					OidcObserver.disabledInstance(), gate);
			OidcProviderMetadata provider = metadata(server).build(); respond(server, 503, "application/json", "{}");
			OAuthErrorResponseException failure = null;
			for (int call = 0; call < 3; call++)
				failure = assertThrows(OAuthErrorResponseException.class, () -> endpoint.fetch(provider, keys(), auth.getTokens(), auth.getIssuer(), auth.getSubject(),
						"client", null, Duration.ZERO, Set.of(), com.revetsec.internal.http.Deadline.fromNow(Duration.ofSeconds(15))));
			OAuthErrorResponseException cached = assertThrows(OAuthErrorResponseException.class, () -> endpoint.fetch(provider, keys(), auth.getTokens(), auth.getIssuer(), auth.getSubject(),
					"client", null, Duration.ZERO, Set.of(), com.revetsec.internal.http.Deadline.fromNow(Duration.ofSeconds(15))));
			assertNotSame(failure, cached); assertEquals(Objects.requireNonNull(failure).getStatus(), cached.getStatus());
			assertEquals(3, server.getHitCount("/userinfo")); nanos.addAndGet(Duration.ofSeconds(11).toNanos());
			for (int call = 0; call < 2; call++) {
				respond(server, 200, "application/json", json());
				assertEquals(SUBJECT, endpoint.fetch(provider, keys(), auth.getTokens(), auth.getIssuer(), auth.getSubject(), "client", null, Duration.ZERO, Set.of(),
						com.revetsec.internal.http.Deadline.fromNow(Duration.ofSeconds(15))).getSubject());
			}
			assertEquals(5, server.getHitCount("/userinfo"));
		}
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> userInfoRecoveryReleasesProbeWhenResponseClockFails() {
		return Stream.of("absent", "15", "Sun, 06 Nov 1994 08:49:37 GMT").map(header -> DynamicTest.dynamicTest(header, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				var authentication = authenticate(server, builder(server).build(), ACCESS, 300);
				var provider = metadata(server).build();
				var nanos = new AtomicLong();
				var unavailable = new AtomicBoolean();
				Clock clock = new Clock() {
					@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
					@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { throw new UnsupportedOperationException(); }
					@Override public @NonNull Instant instant() {
						if (unavailable.get()) throw new IllegalStateException("clock unavailable");
						return NOW;
					}
				};
				var endpoint = new UserInfoEndpoint(com.revetsec.internal.http.HttpExchange.fromHttpClient(TestTls.httpClient(),
						com.revetsec.OutboundUriPolicy.defaultInstance(), false), Duration.ofSeconds(10), clock, OidcObserver.disabledInstance(),
						new UserInfoAttemptGate(Duration.ofSeconds(1), nanos::get));
				java.util.function.Supplier<OidcUserInfo> fetch = () -> endpoint.fetch(provider, keys(), authentication.getTokens(), authentication.getIssuer(),
						authentication.getSubject(), "client",
						null, Duration.ZERO, Set.of(), com.revetsec.internal.http.Deadline.fromNow(Duration.ofSeconds(15)));
				respond(server, 429, "application/json", "{}");
				assertEquals(429, assertThrows(OAuthErrorResponseException.class, fetch::get).getStatus());
				nanos.set(Duration.ofSeconds(1).toNanos());
				server.script("/userinfo", exchange -> {
					var response = TestHttpsServer.Response.withStatus(401);
					if (!header.equals("absent")) response.header("Retry-After", header);
					unavailable.set(true);
					exchange.send(response.build());
				});
				if (header.endsWith("GMT")) {
					var failure = assertThrows(OAuthConfigurationException.class, fetch::get);
					assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE, failure.getReason());
					assertNull(failure.getCause());
				} else {
					var failure = assertThrows(OAuthErrorResponseException.class, fetch::get);
					assertEquals(401, failure.getStatus());
					assertEquals(header.equals("absent") ? Optional.empty() : Optional.of(Duration.ofSeconds(15)), failure.getRetryAfter());
				}
				unavailable.set(false);
				respond(server, 200, "application/json", json());
				assertEquals(SUBJECT, fetch.get().getSubject());
				assertEquals(3, server.getHitCount("/userinfo"));
			}
		}));
	}

	@Test
	void userInfoAlgorithmCapabilitiesAreImmutableAndSeparateFromIdTokenPolicy() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			Set<String> algorithms = new HashSet<>(Set.of("ES256")); OidcProviderMetadata metadata = metadata(server).userInfoSigningAlgValuesSupported(algorithms).build(); algorithms.clear();
			assertEquals(Set.of("ES256"), metadata.getUserInfoSigningAlgValuesSupported().orElseThrow()); assertThrows(UnsupportedOperationException.class, () -> metadata.getUserInfoSigningAlgValuesSupported().orElseThrow().clear());
			String combinedKeys = TestJwk.keySet(List.of(TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toJson(), TestJwk.withFixture(Fixture.IDP_SIGNING_EC_P256).kid("ec").alg("ES256").toJson()));
			OidcClient client = OidcClient.withProviderMetadata(metadata).clientId("client").redirectUri(CALLBACK).jwksSource(StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(combinedKeys)).getJwks())).clock(CLOCK).httpClient(TestTls.httpClient()).userInfoSignedResponseAlgorithm(JwsAlgorithm.ES256).build();
			assertTrue(server.getRequests().isEmpty()); OidcAuthentication auth = authenticate(server, client, ACCESS, 300);
			String compact = TestJws.withAlgorithm(Algorithm.ES256).kid("ec").payload(JsonText.object(new ArrayList<>(claims(server).entrySet()))).sign(Fixture.IDP_SIGNING_EC_P256.getPrivateKey());
			respond(server, 200, "application/jwt", compact); assertTrue(assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(auth)).getUserInfo().isSigned());
			assertEquals(SUBJECT, auth.getSubject());
		}
	}

	@Test
	void timedOutUserInfoIsNotRetriedAndDoesNotBackOffLaterCallers() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server).requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1)).build();
			OidcAuthentication auth = authenticate(server, client, ACCESS, 300); server.script("/userinfo", TestHttpsServer.Script.fromTarpit());
			OAuthException failure = assertThrows(OAuthException.class, () -> client.fetchUserInfoResult(auth)); assertEquals(OAuthException.Reason.NETWORK_FAILURE, failure.getReason());
			assertEquals(1, server.getHitCount("/userinfo")); respond(server, 200, "application/json", json());
			assertEquals(SUBJECT, assertInstanceOf(OidcUserInfoResult.Succeeded.class,
					client.fetchUserInfoResult(auth)).getUserInfo().getSubject());
			assertEquals(2, server.getHitCount("/userinfo")); assertRedacted(failure.toString());
		}
	}
	@Test
	void interruptedCallerDoesNotPoisonLaterUserInfoCalls() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server).build(); OidcAuthentication auth = authenticate(server, client, ACCESS, 300); respond(server, 200, "application/json", json());
			try {
				Thread.currentThread().interrupt(); assertEquals(OAuthException.Reason.INTERRUPTED, assertThrows(OAuthException.class, () -> client.fetchUserInfoResult(auth)).getReason()); assertTrue(Thread.currentThread().isInterrupted());
			} finally { Thread.interrupted(); }
			assertEquals(SUBJECT, assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(auth)).getUserInfo().getSubject());
		}
	}

	private static void assertSafeFailure(@NonNull Object failure) throws IllegalAccessException {
		if (failure instanceof Throwable throwable) { assertNull(throwable.getCause()); throwable.addSuppressed(new IllegalStateException(ACCESS)); assertEquals(0, throwable.getSuppressed().length); } assertRedacted(failure.toString());
		for (Class<?> type = failure.getClass(); type != RuntimeException.class && type != Object.class; type = type.getSuperclass()) {
			for (var field : type.getDeclaredFields()) {
				if (java.lang.reflect.Modifier.isStatic(field.getModifiers())) continue;
				field.setAccessible(true); Object value = field.get(failure);
				assertFalse(value instanceof OidcUserInfo || value instanceof OidcAuthentication || value instanceof IdToken || value instanceof Jwt || value instanceof AccessToken || value instanceof RefreshToken);
				if (value instanceof String text) assertRedacted(text);
			}
		}
	}

	private static void pause() { try { new CountDownLatch(1).await(2, TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } }
	private static void assertRedacted(@NonNull String text) { for (String value : List.of(ACCESS, REFRESH, SUBJECT, EMAIL)) assertFalse(text.contains(value), "Disclosed test-only sentinel"); }
	private static @NonNull String json() { return "{\"sub\":" + JsonText.string(SUBJECT) + "}"; }
	@Test
	void userInfoAfterRefreshUsesNewCredentialAndOriginalIdentityWithStoredReference() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server).build(); OidcAuthentication auth = authenticate(server, client, ACCESS, 0);
			OidcSessionReference stored = assertInstanceOf(OidcSessionReferenceParseResult.Succeeded.class, OidcSessionReference.fromSerializedFormResult(auth.getSessionReference().toSerializedForm())).getReference();
			server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
					"{\"access_token\":\"TEST-ONLY-refreshed-userinfo\",\"token_type\":\"Bearer\",\"expires_in\":300}")));
			OidcRefresh refreshed = assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(auth.getTokens().getRefreshToken().orElseThrow(), stored)).getRefresh();
			respond(server, 200, "application/json", json()); assertEquals(SUBJECT, assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(refreshed)).getUserInfo().getSubject());
			assertTrue(refreshed.getIdToken().isEmpty()); assertSame(stored, refreshed.getSessionReference());
			assertEquals(Optional.of("Bearer TEST-ONLY-refreshed-userinfo"), server.getRequests("/userinfo").get(0).getHeader("Authorization"));
			assertEquals(OidcValidationException.Reason.USERINFO_ACCESS_TOKEN_EXPIRED, assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(auth)).getReason());
		}
	}

	@Test
	void userInfoAfterARefreshNeedsOnlyTheStoredReference() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcSessionReference stored = assertInstanceOf(OidcSessionReferenceParseResult.Succeeded.class, OidcSessionReference.fromSerializedFormResult(
					authenticate(server, builder(server).build(), ACCESS, 300).getSessionReference().toSerializedForm())).getReference();
			// A new client, as after a restart. Its provider returns an ID token with one refresh and none with the other.
			OidcClient restarted = builder(server).build();
			Map<String, String> claims = claims(server);
			claims.put("iat", Long.toString(NOW.getEpochSecond())); claims.put("exp", Long.toString(NOW.plusSeconds(300).getEpochSecond()));
			for (String idToken : List.of("", ",\"id_token\":" + JsonText.string(sign(claims, false)))) {
				OidcRefresh refreshed = refresh(server, restarted, stored, idToken);
				respond(server, 200, "application/json", "{\"sub\":" + JsonText.string(SUBJECT) + ",\"email\":" + JsonText.string(EMAIL) + "}");
				// Any client of the same issuer and registration can use the result, such as one on another node.
				for (OidcClient client : List.of(restarted, builder(server).build())) {
					OidcUserInfo info = assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(refreshed)).getUserInfo();
					assertEquals(SUBJECT, info.getSubject()); assertEquals(server.getBaseUri().toString(), info.getIssuer());
				}
				respond(server, 200, "application/json", "{\"sub\":\"other\"}");
				OidcUserInfoResult.Rejected other = assertInstanceOf(OidcUserInfoResult.Rejected.class, restarted.fetchUserInfoResult(refreshed));
				assertEquals(OidcValidationException.Reason.USERINFO_SUBJECT_MISMATCH, other.getReason()); assertSafeFailure(other);
			}
			for (TestHttpsServer.RecordedRequest request : server.getRequests("/userinfo"))
				assertEquals(Optional.of("Bearer TEST-ONLY-refreshed-userinfo"), request.getHeader("Authorization"));
		}
	}

	@Test
	void aRefreshOfAnotherIssuerOrClientIsRefusedBeforeAnyRequest() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			AtomicReference<OidcValidationException> observed = new AtomicReference<>();
			OidcObserver observer = new OidcObserver() {
				@Override public void didRejectUserInfo(@NonNull OidcValidationException failure) { observed.set(failure); }
			};
			OidcClient client = builder(server).build();
			OidcRefresh refreshed = refresh(server, client, authenticate(server, client, ACCESS, 300).getSessionReference(), "");
			int before = server.getRequests().size();
			for (OidcClient other : List.of(lazy(server).clientId("other").trustedAudiences(Set.of("client")).observer(observer).build(),
					OidcClient.withIssuer(server.uri("/other-issuer").toString()).clientId("client").redirectUri(CALLBACK)
							.httpClient(TestTls.httpClient()).clock(CLOCK).observer(observer).build())) {
				observed.set(null);
				OidcUserInfoResult.Rejected failure = assertInstanceOf(OidcUserInfoResult.Rejected.class, other.fetchUserInfoResult(refreshed));
				assertEquals(OidcValidationException.Reason.USERINFO_AUTHENTICATION_MISMATCH, failure.getReason()); assertSafeFailure(failure);
				assertEquals(failure.getReason(), Objects.requireNonNull(observed.get()).getReason());
			}
			assertEquals(before, server.getRequests().size());
		}
	}

	private static @NonNull OidcRefresh refresh(@NonNull TestHttpsServer server, @NonNull OidcClient client, @NonNull OidcSessionReference reference,
			@NonNull String idToken) {
		server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
				"{\"access_token\":\"TEST-ONLY-refreshed-userinfo\",\"token_type\":\"Bearer\",\"expires_in\":300" + idToken + "}")));
		return assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(RefreshToken.fromValue(REFRESH), reference)).getRefresh();
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> trustedStorageRepresentationChangesRetainOriginalIdentity() {
		return Stream.of("member order", "singleton audience", "audience order", "numeric scale").map(mode -> DynamicTest.dynamicTest(mode, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				OidcClient client = builder(server).trustedAudiences(Set.of("other")).build();
				Map<String, String> original = new LinkedHashMap<>();
				original.put("azp", "\"client\""); original.put("sid", "\"TEST-ONLY-session\"");
				original.put("auth_time", Long.toString(NOW.getEpochSecond()));
				if (mode.equals("audience order")) original.put("aud", "[\"client\",\"other\"]");
				OidcAuthentication auth = authenticate(server, client, ACCESS, 0, original);
				OidcSessionReference stored = storedReference(auth.getSessionReference(), envelope -> {}, fields -> {
					switch (mode) {
						case "member order" -> {
							List<Map.Entry<String, JsonValue>> entries = new ArrayList<>(fields.entrySet()); Collections.reverse(entries);
							fields.clear(); for (var entry : entries) fields.put(entry.getKey(), entry.getValue());
						}
						case "singleton audience" -> fields.put("aud", JsonArray.fromElements(List.of(JsonString.fromValue("client"))));
						case "audience order" -> fields.put("aud", JsonArray.fromElements(List.of(JsonString.fromValue("other"), JsonString.fromValue("client"))));
						case "numeric scale" -> {
							JsonNumber equivalent = JsonNumber.fromValue(new java.math.BigDecimal(NOW.getEpochSecond() + ".0"));
							fields.put("iat", equivalent); fields.put("auth_time", equivalent);
						}
						default -> throw new AssertionError(mode);
					}
				});
				assertNotEquals(auth.getSessionReference().toSerializedForm(), stored.toSerializedForm());
				assertTrue(auth.getSessionReference().matchesOriginalReference(stored));
				server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
						"{\"access_token\":\"TEST-ONLY-refreshed-userinfo\",\"token_type\":\"Bearer\",\"expires_in\":300}")));
				OidcRefresh refreshed = assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(auth.getTokens().getRefreshToken().orElseThrow(), stored)).getRefresh();
				respond(server, 200, "application/json", json());
				assertEquals(SUBJECT, assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(refreshed)).getUserInfo().getSubject());
				assertEquals(Optional.of("Bearer TEST-ONLY-refreshed-userinfo"), server.getRequests("/userinfo").get(0).getHeader("Authorization"));
				assertEquals(1, server.getHitCount("/userinfo"));
			}
		}));
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> aChangedContinuityFieldNoLongerMatchesTheOriginalReference() {
		return Stream.of("client_id", "nonce_digest", "iss", "sub", "aud", "iat", "azp", "auth_time", "sid", "remove azp", "remove auth_time", "remove sid")
				.map(field -> DynamicTest.dynamicTest(field, () -> {
					try (TestHttpsServer server = TestHttpsServer.start()) {
						OidcClient client = builder(server).trustedAudiences(Set.of("other")).build();
						Map<String, String> originalClaims = new LinkedHashMap<>(Map.of("azp", "\"client\"", "sid", "\"TEST-ONLY-session\"", "auth_time", Long.toString(NOW.getEpochSecond())));
						if (field.equals("client_id")) originalClaims.put("aud", "[\"client\",\"other\"]");
						OidcSessionReference original = authenticate(server, client, ACCESS, 300, originalClaims).getSessionReference();
						OidcSessionReference changed = storedReference(original, envelope -> {
							if (field.equals("client_id")) envelope.put(field, JsonString.fromValue("other"));
							if (field.equals("nonce_digest")) envelope.put(field, JsonString.fromValue(OidcSessionReference.digest("other nonce")));
						}, fields -> {
							if (field.startsWith("remove ")) fields.remove(field.substring(7));
							else if (field.equals("aud")) fields.put("aud", JsonArray.fromElements(List.of(JsonString.fromValue("client"), JsonString.fromValue("other"))));
							else if (field.equals("iat") || field.equals("auth_time")) fields.put(field, JsonNumber.fromValue(NOW.plusSeconds(1).getEpochSecond()));
							else if (!field.equals("nonce_digest") && !field.equals("client_id")) fields.put(field, JsonString.fromValue("other"));
						});
						assertFalse(original.matchesOriginalReference(changed));
					}
					}));
	}

	private static @NonNull OidcSessionReference storedReference(@NonNull OidcSessionReference original, @NonNull Consumer<@NonNull Map<@NonNull String, @NonNull JsonValue>> changeEnvelope,
			@NonNull Consumer<@NonNull Map<@NonNull String, @NonNull JsonValue>> changeClaims) throws Exception {
		JsonObject parsed = (JsonObject) JsonCodec.parse(original.toSerializedForm().getBytes(StandardCharsets.UTF_8), JsonLimits.protocolDocument(65_536));
		Map<String, JsonValue> envelope = new LinkedHashMap<>(parsed.getMembers());
		Map<String, JsonValue> claims = new LinkedHashMap<>(((JsonObject) java.util.Objects.requireNonNull(envelope.get("claims"))).getMembers());
		changeEnvelope.accept(envelope); changeClaims.accept(claims); envelope.put("claims", JsonObject.fromMembers(claims));
		return assertInstanceOf(OidcSessionReferenceParseResult.Succeeded.class, OidcSessionReference.fromSerializedFormResult(JsonObject.fromMembers(envelope).toJson())).getReference();
	}

	@Test
	void refreshedUserInfoRetainsSignedPolicyAndSubjectChecks() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server).userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).build();
			OidcAuthentication auth = authenticate(server, client, ACCESS, 300);
			server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
					"{\"access_token\":\"TEST-ONLY-refreshed-userinfo\",\"token_type\":\"Bearer\"}")));
			OidcRefresh refreshed = assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(auth.getTokens().getRefreshToken().orElseThrow(), auth.getSessionReference())).getRefresh();
			respond(server, 200, "application/jwt", sign(claims(server), false)); assertTrue(assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(refreshed)).getUserInfo().isSigned());
			respond(server, 200, "application/json", json());
			assertEquals(OidcValidationException.Reason.USERINFO_FORMAT_MISMATCH, assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(refreshed)).getReason());
			Map<String,String> changed = claims(server); changed.put("sub", "\"other\""); respond(server, 200, "application/jwt", sign(changed, false));
			assertEquals(OidcValidationException.Reason.USERINFO_SUBJECT_MISMATCH, assertInstanceOf(OidcUserInfoResult.Rejected.class, client.fetchUserInfoResult(refreshed)).getReason());
		}
	}

	private static @NonNull String keyJson() { return TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toKeySetJson(); }
	private static @NonNull StaticJwksSource keys() { return StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(keyJson())).getJwks()); }
	private static OidcProviderMetadata.@NonNull Builder metadata(@NonNull TestHttpsServer server) { return OidcProviderMetadata.withIssuer(server.getBaseUri().toString()).authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token")).jwksUri(server.uri("/jwks")).userInfoEndpoint(server.uri("/userinfo")); }
	private static OidcClient.@NonNull Builder builder(@NonNull TestHttpsServer server) { return OidcClient.withProviderMetadata(metadata(server).build()).clientId("client").redirectUri(CALLBACK).clock(CLOCK).httpClient(TestTls.httpClient()).jwksSource(keys()); }
	private static OidcClient.@NonNull Builder lazy(@NonNull TestHttpsServer server) { return OidcClient.withIssuer(server.getBaseUri().toString()).clientId("client").redirectUri(CALLBACK).clock(CLOCK).httpClient(TestTls.httpClient()).jwksSource(keys()); }
	private static @NonNull Map<@NonNull String,@NonNull String> claims(@NonNull TestHttpsServer server) { Map<String,String> claims = new LinkedHashMap<>(); claims.put("iss", JsonText.string(server.getBaseUri().toString())); claims.put("sub", JsonText.string(SUBJECT)); claims.put("aud", "\"client\""); return claims; }
	private static @NonNull String sign(@NonNull Map<@NonNull String,@NonNull String> claims, boolean forged) { return TestJws.withAlgorithm(Algorithm.RS256).kid("key").payload(JsonText.object(new ArrayList<>(claims.entrySet()))).sign(forged ? Fixture.NEGATIVE_ATTACKER_RSA_2048.getPrivateKey() : Fixture.IDP_SIGNING_RSA_2048.getPrivateKey()); }
	@Test void userInfoHasItsOwnNonceAndNoThirdAttempt() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = builder(server).requireDpop(true).dpopKeySealer(TestSealers.fromFixedKey()).build();
			OidcAuthentication authentication = authenticate(server, client, ACCESS, 300);
			var challenged = TestHttpsServer.Response.withStatus(401).header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"")
					.header("DPoP-Nonce", "first").build();
			var second = TestHttpsServer.Response.withStatus(401).header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"")
					.header("DPoP-Nonce", "second").build();
			var good = TestHttpsServer.Response.withStatus(200).header("Content-Type", "application/json")
					.header("DPoP-Nonce", "success").body(json()).build();
			server.script("/userinfo", TestHttpsServer.Script.fromSequence(List.of(challenged, second, good, good)));
			var denial = assertInstanceOf(OidcUserInfoResult.RejectedEndpoint.class, client.fetchUserInfoResult(authentication));
			assertEquals(401, denial.getStatus());
			assertEquals(OAuthEndpointError.USE_DPOP_NONCE, denial.getError());
			assertEquals(2, server.getHitCount("/userinfo"));
			assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(authentication));
			assertInstanceOf(OidcUserInfoResult.Succeeded.class, client.fetchUserInfoResult(authentication));
			var calls = server.getRequests("/userinfo");
			for (int i = 0; i < calls.size(); i++) {
				var call = calls.get(i);
				assertEquals("DPoP " + ACCESS, call.getHeader("Authorization").orElseThrow());
				String proof = call.getHeader("DPoP").orElseThrow();
				String claims = new String(java.util.Base64.getUrlDecoder().decode(proof.split("\\.", -1)[1]), java.nio.charset.StandardCharsets.UTF_8);
				assertTrue(claims.contains("\"ath\""));
				if (i == 0) assertFalse(claims.contains("\"nonce\""));
				else assertTrue(claims.contains("\"nonce\":\"" + List.of("first", "second", "success").get(i - 1) + "\""));
			}
		}
	}

	private static @NonNull OidcAuthentication authenticate(@NonNull TestHttpsServer server, @NonNull OidcClient client, @NonNull String access, long lifetime) throws Exception {
		return authenticate(server, client, access, lifetime, Map.of());
	}
	private static @NonNull OidcAuthentication authenticate(@NonNull TestHttpsServer server, @NonNull OidcClient client, @NonNull String access, long lifetime, @NonNull Map<@NonNull String, @NonNull String> additionalClaims) throws Exception {
		AuthorizationRedirect redirect = client.beginAuthentication(); QueryParameters query = QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery());
		Map<String,String> claims = claims(server); claims.put("nonce", JsonText.string(query.getValues("nonce").get(0))); claims.put("iat", Long.toString(NOW.getEpochSecond())); claims.put("exp", Long.toString(NOW.plusSeconds(300).getEpochSecond()));
		claims.putAll(additionalClaims);
		server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200, "{\"access_token\":" + JsonText.string(access) + ",\"token_type\":\"" + (query.getValues("dpop_jkt").isEmpty() ? "Bearer" : "DPoP") + "\",\"expires_in\":" + lifetime + ",\"refresh_token\":" + JsonText.string(REFRESH) + ",\"id_token\":" + JsonText.string(sign(claims, false)) + "}")));
		StateSealer sealer = TestSealers.fromFixedKey(); PendingAuthorizationSource source = PendingAuthorizationSource.fromSealedForm(redirect.getPendingAuthorization().toSealedForm(sealer, "userinfo"), sealer, "userinfo");
		return assertInstanceOf(OidcAuthenticationResult.Succeeded.class, client.completeAuthenticationResult(assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + query.getValues("state").get(0) + "&code=TEST-ONLY-code")).getResponse(), source, CALLBACK)).getAuthentication();
	}
	private static void respond(@NonNull TestHttpsServer server, int status, @NonNull String media, @NonNull String body) { server.script("/userinfo", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(status).header("Content-Type", media).body(body).build())); }
	private static void discovery(@NonNull TestHttpsServer server, @Nullable String algorithms) { server.script(DISCOVERY, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200, "{\"issuer\":" + JsonText.string(server.getBaseUri().toString()) + ",\"authorization_endpoint\":" + JsonText.string(server.uri("/authorize").toString()) + ",\"token_endpoint\":" + JsonText.string(server.uri("/token").toString()) + ",\"jwks_uri\":" + JsonText.string(server.uri("/jwks").toString()) + ",\"userinfo_endpoint\":" + JsonText.string(server.uri("/userinfo").toString()) + ",\"subject_types_supported\":[\"public\"],\"id_token_signing_alg_values_supported\":[\"RS256\"],\"response_types_supported\":[\"code\"]" + (algorithms == null ? "" : ",\"userinfo_signing_alg_values_supported\":" + algorithms) + "}"))); }

	@Test void dpopRefreshRetainsTheKeyWithoutAnIdTokenAndRejectsABearerResult() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = builder(server).requireDpop(true).dpopKeySealer(TestSealers.fromFixedKey()).build();
			var login = authenticate(server, client, ACCESS, 300);
			var original = login.getTokens().getRefreshToken().orElseThrow();
			var key = original.getDpopKey().orElseThrow();
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					TestHttpsServer.Response.fromJson(200, "{\"access_token\":\"TEST-ONLY-next\",\"token_type\":\"DPoP\",\"expires_in\":300}"),
					TestHttpsServer.Response.fromJson(200, "{\"access_token\":\"TEST-ONLY-wrong\",\"token_type\":\"Bearer\",\"refresh_token\":\"TEST-ONLY-rotated\"}"))));
			var refresh = assertInstanceOf(OidcRefreshResult.Succeeded.class,
					client.refreshResult(original, login.getSessionReference())).getRefresh();
			assertTrue(refresh.getIdToken().isEmpty());
			assertTrue(refresh.getTokens().getRefreshToken().isEmpty());
			assertEquals(original.getValue(), refresh.getRefreshToken().getValue());
			assertSame(key, refresh.getRefreshToken().getDpopKey().orElseThrow());
			assertSame(key, refresh.getTokens().getAccessToken().getDpopKey().orElseThrow());
			var refused = assertInstanceOf(OidcRefreshResult.Rejected.class,
					client.refreshResult(refresh.getRefreshToken(), refresh.getSessionReference()));
			assertEquals(OidcValidationException.Reason.TOKEN_TYPE_UNSUPPORTED, refused.getReason());
			assertEquals("TEST-ONLY-rotated", refused.getRefreshTokenToRevoke().orElseThrow().getValue());
			assertSame(key, refused.getRefreshTokenToRevoke().orElseThrow().getDpopKey().orElseThrow());
		}
	}

	@Test void ineligiblePublicRefreshUpgradeStopsBeforeDiscovery() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var login = authenticate(server, builder(server).requireDpop(true).dpopKeySealer(TestSealers.fromFixedKey()).build(), ACCESS, 300);
			var client = lazy(server).requireDpop(true).dpopKeySealer(TestSealers.fromFixedKey()).build();
			var bound = login.getTokens().getRefreshToken().orElseThrow();
			var upgrade = TokenRequestOptions.builder().allowDpopUpgrade(true).build();
			int posts = server.getHitCount("/token");
			assertThrows(IllegalArgumentException.class, () -> client.refreshResult(bound, login.getSessionReference(), upgrade));
			assertEquals(0, server.getHitCount(DISCOVERY));
			assertEquals(posts, server.getHitCount("/token"));
		}
	}
}
