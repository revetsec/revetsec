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

import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.jose.RemoteJwksSource;
import com.revetsec.oauth.AuthorizationServerMetadata;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthEndpoint;
import com.revetsec.oauth.OAuthEndpointError;
import com.revetsec.oauth.OAuthRevocationResult;
import com.revetsec.oauth.RefreshToken;
import com.revetsec.oauth.TokenTypeHint;
import com.revetsec.testing.JsonText;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestHttpsServer.Response;
import com.revetsec.testing.TestHttpsServer.Script;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A refresh that the provider answered but the client refused or could not finish checking. The provider here accepts each
 * refresh token once, as many do, so losing the replacement would lose the session and leave its grant without anyone who
 * can revoke it.
 */
final class OidcRefreshRecoveryTests {
	private static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	private static final Response NO_KEYS = Response.fromStatus(503);

	@Test void aKeyOutageAfterTheResponseKeepsTheSessionRefreshable() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestClock clock = TestClock.fromInstant(NOW);
			List<String> events = new ArrayList<>();
			// The provider signs with a key that the cached key set lacks, and its key endpoint fails for a while.
			server.script("/jwks", Script.fromSequence(List.of(keySet("old"), NO_KEYS, keySet("new"))));
			server.script("/token", singleUse("refresh-1", true, idToken(server, "new", "subject")));
			OidcClient client = client(server, clock, events);
			OidcSessionReference session = session(server, "client");

			OidcRefreshResult.Unverified unfinished = assertInstanceOf(OidcRefreshResult.Unverified.class,
					client.refreshResult(RefreshToken.fromValue("refresh-1"), session));
			assertEquals("refresh-2", unfinished.getRefreshToken().getValue());
			assertEquals(OidcRefreshResult.UnverifiedReason.SIGNING_KEY_UNAVAILABLE, unfinished.getReason());
			assertEquals("OidcRefreshResult{outcome=Unverified, data=<redacted>}", unfinished.toString());
			assertEquals(List.of(), events);

			clock.advance(Duration.ofMinutes(5));
			assertEquals(OAuthEndpointError.INVALID_GRANT, assertInstanceOf(OidcRefreshResult.RejectedEndpoint.class,
					client.refreshResult(RefreshToken.fromValue("refresh-1"), session)).getError());
			OidcRefresh refreshed = assertInstanceOf(OidcRefreshResult.Succeeded.class,
					client.refreshResult(unfinished.getRefreshToken(), session)).getRefresh();
			assertEquals("refresh-3", refreshed.getRefreshToken().getValue());
			assertTrue(refreshed.getIdToken().isPresent());
			assertEquals(List.of("refreshed"), events);
		}
	}

	@Test void aKeyThatTheSourceMayNotAskForYetLeavesTheRefreshUnverified() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestClock clock = TestClock.fromInstant(NOW);
			server.script("/jwks", Script.fromSequence(List.of(keySet("old"), keySet("old"), keySet("new"))));
			server.script("/token", singleUse("refresh-1", true, idToken(server, "new", "subject")));
			OidcClient client = client(server, clock, new ArrayList<>());
			OidcSessionReference session = session(server, "client");
			RefreshToken current = RefreshToken.fromValue("refresh-1");
			// The first refresh asks again for the missing key. The second may not, so soon after.
			for (int refresh = 0; refresh < 2; refresh++) {
				OidcRefreshResult.Unverified unfinished = assertInstanceOf(OidcRefreshResult.Unverified.class, client.refreshResult(current, session));
				assertEquals(OidcRefreshResult.UnverifiedReason.SIGNING_KEY_UNAVAILABLE, unfinished.getReason());
				current = unfinished.getRefreshToken();
			}
			assertEquals(2, server.getHitCount("/jwks"));
			clock.advance(Duration.ofMinutes(5));
			assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(current, session));
		}
	}

	@Test void aRefreshWithoutAReplacementReturnsTheTokenThatWasSent() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = client(server, TestClock.fromInstant(NOW), new ArrayList<>());
			RefreshToken sent = RefreshToken.fromValue("refresh-1");
			server.script("/jwks", Script.fromSequence(List.of(keySet("old"), NO_KEYS)));
			server.script("/token", singleUse("refresh-1", false, idToken(server, "new", "subject")));
			assertSame(sent, assertInstanceOf(OidcRefreshResult.Unverified.class,
					client.refreshResult(sent, session(server, "client"))).getRefreshToken());
			server.script("/token", singleUse("refresh-1", false, idToken(server, "old", "other")));
			assertSame(sent, assertInstanceOf(OidcRefreshResult.Rejected.class,
					client.refreshResult(sent, session(server, "client"))).getRefreshTokenToRevoke().orElseThrow());
		}
	}

	@Test void aRefusedRefreshReturnsItsTokenOnlyForRevocation() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			List<String> events = new ArrayList<>();
			server.script("/jwks", Script.fromResponse(keySet("old")));
			server.script("/token", singleUse("refresh-1", true, idToken(server, "old", "other")));
			server.script("/revoke", Script.fromResponse(Response.fromStatus(200)));
			OidcRefreshResult.Rejected refused = assertInstanceOf(OidcRefreshResult.Rejected.class, client(server, TestClock.fromInstant(NOW), events)
					.refreshResult(RefreshToken.fromValue("refresh-1"), session(server, "client")));
			assertEquals(OidcValidationException.Reason.REFRESHED_ID_TOKEN_MISMATCH, refused.getReason());
			assertEquals(List.of("rejected:REFRESHED_ID_TOKEN_MISMATCH"), events);
			assertFalse(refused.toString().contains("refresh-"));

			OAuthClient oauth = OAuthClient.withAuthorizationServerMetadata(AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
					.authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token")).revocationEndpoint(server.uri("/revoke"))
					.build()).clientId("client").clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient()).build();
			assertInstanceOf(OAuthRevocationResult.Succeeded.class,
					oauth.revokeResult(refused.getRefreshTokenToRevoke().orElseThrow().getValue(), TokenTypeHint.REFRESH_TOKEN));
			assertEquals(List.of("refresh-2"), form(server.getRequests("/revoke").get(0)).getValues("token"));
		}
	}

	@Test void aSessionOfAnotherClientHasNoTokenToRevoke() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcRefreshResult.Rejected refused = assertInstanceOf(OidcRefreshResult.Rejected.class,
					client(server, TestClock.fromInstant(NOW), new ArrayList<>()).refreshResult(RefreshToken.fromValue("refresh-1"), session(server, "another")));
			assertTrue(refused.getRefreshTokenToRevoke().isEmpty());
			assertEquals(0, server.getRequests().size());
		}
	}

	@Test void anInterruptionAfterTheResponseKeepsTheTokenAndTheInterruptStatus() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/jwks", Script.fromResponse(keySet("old")));
			server.script("/token", singleUse("refresh-1", true, idToken(server, "new", "subject")));
			OidcClient client = builder(server, TestClock.fromInstant(NOW)).observer(new OidcObserver() {
				@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri, @NonNull Integer status, @NonNull Duration elapsed) {
					if (endpoint == OAuthEndpoint.TOKEN) Thread.currentThread().interrupt();
				}
			}).build();
			OidcRefreshResult result = client.refreshResult(RefreshToken.fromValue("refresh-1"), session(server, "client"));
			assertTrue(Thread.interrupted());
			OidcRefreshResult.Unverified unfinished = assertInstanceOf(OidcRefreshResult.Unverified.class, result);
			assertEquals("refresh-2", unfinished.getRefreshToken().getValue());
			assertEquals(OidcRefreshResult.UnverifiedReason.CHECK_INCOMPLETE, unfinished.getReason());
		}
	}

	@Test void anErrorInTheKeySourceAfterTheResponseKeepsTheToken() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			AtomicBoolean broken = new AtomicBoolean();
			Clock faulty = new Clock() {
				@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
				@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
				@Override public @NonNull Instant instant() {
					if (broken.get()) throw new NoClassDefFoundError("TEST-ONLY");
					return NOW;
				}
			};
			server.script("/jwks", Script.fromResponse(keySet("old")));
			server.script("/token", singleUse("refresh-1", true, idToken(server, "old", "subject")));
			OidcClient client = builder(server, TestClock.fromInstant(NOW))
					.jwksSource(RemoteJwksSource.withUri(server.uri("/jwks")).clock(faulty).httpClient(TestTls.httpClient()).build())
					.observer(new OidcObserver() {
						@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri, @NonNull Integer status, @NonNull Duration elapsed) {
							if (endpoint == OAuthEndpoint.TOKEN) broken.set(true);
						}
					}).build();
			OidcRefreshResult.Unverified unfinished = assertInstanceOf(OidcRefreshResult.Unverified.class,
					client.refreshResult(RefreshToken.fromValue("refresh-1"), session(server, "client")));
			assertEquals("refresh-2", unfinished.getRefreshToken().getValue());
			assertEquals(OidcRefreshResult.UnverifiedReason.CHECK_INCOMPLETE, unfinished.getReason());
		}
	}

	private static OidcClient.@NonNull Builder builder(@NonNull TestHttpsServer server, @NonNull TestClock clock) {
		return OidcClient.withProviderMetadata(OidcProviderMetadata.withIssuer(server.getBaseUri().toString())
						.authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token")).jwksUri(server.uri("/jwks")).build())
				.clientId("client").redirectUri(URI.create("https://rp.example/callback")).clock(clock).httpClient(TestTls.httpClient());
	}

	private static @NonNull OidcClient client(@NonNull TestHttpsServer server, @NonNull TestClock clock, @NonNull List<@NonNull String> events) {
		return builder(server, clock).observer(new OidcObserver() {
			@Override public void didRejectRefresh(@NonNull OidcValidationException failure) { events.add("rejected:" + failure.getReason()); }
			@Override public void didRefreshTokens(@NonNull Boolean idTokenReturned, @NonNull Boolean refreshTokenReturned) { events.add("refreshed"); }
		}).build();
	}

	/** Accepts only the current refresh token, and replaces {@code refresh-1} by {@code refresh-2} and so on if it rotates. */
	private static @NonNull Script singleUse(@NonNull String first, boolean rotates, @NonNull String idToken) {
		AtomicReference<String> current = new AtomicReference<>(first);
		return exchange -> {
			String valid = requireNonNull(current.get());
			if (!form(exchange.getRequest()).getValues("refresh_token").equals(List.of(valid))) {
				exchange.send(Response.fromJson(400, "{\"error\":\"invalid_grant\"}"));
				return;
			}
			String replacement = rotates ? "refresh-" + (Integer.parseInt(valid.substring("refresh-".length())) + 1) : "";
			if (rotates) current.set(replacement);
			exchange.send(Response.fromJson(200, "{\"access_token\":\"new-access\",\"token_type\":\"Bearer\",\"id_token\":" + JsonText.string(idToken)
					+ (rotates ? ",\"refresh_token\":" + JsonText.string(replacement) : "") + "}"));
		};
	}

	private static @NonNull QueryParameters form(TestHttpsServer.@NonNull RecordedRequest request) {
		try {
			return QueryParameters.parse(request.getBodyAsString());
		} catch (com.revetsec.internal.encoding.EncodingException malformed) {
			throw new AssertionError(malformed);
		}
	}

	/** A stored session, so that a test starts without a login request. */
	private static @NonNull OidcSessionReference session(@NonNull TestHttpsServer server, @NonNull String clientId) {
		return assertInstanceOf(OidcSessionReferenceParseResult.Succeeded.class, OidcSessionReference.fromSerializedFormResult(
				"{\"v\":3,\"client_id\":" + JsonText.string(clientId) + ",\"claims\":{\"iss\":" + JsonText.string(server.getBaseUri().toString())
						+ ",\"sub\":\"subject\",\"aud\":" + JsonText.string(clientId) + ",\"iat\":" + NOW.getEpochSecond()
						+ "},\"required_acr_values\":[]}")).getReference();
	}

	private static @NonNull String idToken(@NonNull TestHttpsServer server, @NonNull String keyId, @NonNull String subject) {
		return TestJws.withAlgorithm(TestJws.Algorithm.RS256).kid(keyId).payload(JsonText.object(List.of(
				Map.entry("iss", JsonText.string(server.getBaseUri().toString())), Map.entry("aud", JsonText.string("client")),
				Map.entry("sub", JsonText.string(subject)), Map.entry("iat", Long.toString(NOW.getEpochSecond())),
				Map.entry("exp", Long.toString(NOW.plusSeconds(3_600).getEpochSecond()))))).sign(Fixture.IDP_SIGNING_RSA_2048.getPrivateKey());
	}

	private static @NonNull Response keySet(@NonNull String keyId) {
		return Response.fromJwks(TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).kid(keyId).alg("RS256").toKeySetJson());
	}
}
