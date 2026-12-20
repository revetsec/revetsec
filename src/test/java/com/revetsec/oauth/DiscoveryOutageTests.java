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

import com.revetsec.testing.JsonText;
import com.revetsec.testing.RecordingObserver;
import com.revetsec.testing.RewindableClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestHttpsServer.Script;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.revetsec.oauth.Phase2Fixtures.AUD;
import static com.revetsec.oauth.Phase2Fixtures.NOW;
import static com.revetsec.oauth.Phase2Fixtures.SECRET;
import static com.revetsec.oauth.Phase2Fixtures.active;
import static com.revetsec.oauth.Phase2Fixtures.bearer;
import static com.revetsec.oauth.Phase2Fixtures.claims;
import static com.revetsec.oauth.Phase2Fixtures.keyJson;
import static com.revetsec.oauth.Phase2Fixtures.response;
import static com.revetsec.oauth.Phase2Fixtures.token;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** What applications see of a discovery outage: sign-in and token validation carry on for the configured time. */
final class DiscoveryOutageTests {
	private static final String METADATA = "/.well-known/oauth-authorization-server";
	private static final Duration LIFETIME = Duration.ofMinutes(10);

	/** One public client that discovers its provider. */
	private interface Application {
		void work() throws Exception;
		void warmUp();
	}

	@FunctionalInterface
	private interface Factory {
		@NonNull Application create(@NonNull TestHttpsServer server, @NonNull RewindableClock clock, @Nullable Duration maximumStaleness,
				@NonNull AccessTokenObserver observer);
	}

	private static final Map<@NonNull String, @NonNull Factory> CLIENTS = new java.util.TreeMap<>(Map.of(
			"browser authorization", DiscoveryOutageTests::signIn,
			"JWT access tokens", DiscoveryOutageTests::jwt,
			"token introspection", DiscoveryOutageTests::introspection));

	@TestFactory @NonNull List<@NonNull DynamicTest> anOutageIsBridgedForTwelveHoursByDefault() {
		return bridged(null, Duration.ofHours(12));
	}

	@TestFactory @NonNull List<@NonNull DynamicTest> theSettingBoundsHowLongAnOutageIsBridged() {
		return bridged(Duration.ofHours(1), Duration.ofHours(1));
	}

	private static @NonNull List<@NonNull DynamicTest> bridged(@Nullable Duration setting, @NonNull Duration expected) {
		return CLIENTS.entrySet().stream().map(client -> DynamicTest.dynamicTest(client.getKey(), () -> {
			try (TestHttpsServer server = provider()) {
				RewindableClock clock = RewindableClock.fromInstant(NOW);
				RecordingObserver<AccessTokenObserver> events = RecordingObserver.fromInterface(AccessTokenObserver.class);
				Application application = client.getValue().create(server, clock, setting, events.getObserver());
				application.warmUp();
				clock.advance(LIFETIME);
				response(server, METADATA, 503, "application/json", "{}");
				application.work();
				assertEquals(503, assertThrows(OAuthErrorResponseException.class, application::warmUp).getStatus());
				application.work();
				assertEquals(2, server.getHitCount(METADATA));
				assertEquals(List.of(List.of(server.uri(METADATA), expected), List.of(server.uri(METADATA), expected)),
						events.getCalls("didServeStaleMetadata").stream().map(call -> List.of(call.getArguments().get(0),
								// Elapsed time also runs while the test does, so only its whole minutes are exact.
								((Duration) call.getArguments().get(1)).plusSeconds(59).truncatedTo(java.time.temporal.ChronoUnit.MINUTES))).toList());
				clock.set(NOW.plus(LIFETIME).plus(expected).minusNanos(1));
				application.work();
				clock.advance(Duration.ofNanos(1));
				assertEquals(503, assertThrows(OAuthErrorResponseException.class, application::work).getStatus());
			}
		})).toList();
	}

	@TestFactory @NonNull List<@NonNull DynamicTest> zeroStalenessFailsAsSoonAsTheDocumentExpires() {
		return CLIENTS.entrySet().stream().map(client -> DynamicTest.dynamicTest(client.getKey(), () -> {
			try (TestHttpsServer server = provider()) {
				RewindableClock clock = RewindableClock.fromInstant(NOW);
				Application application = client.getValue().create(server, clock, Duration.ZERO, AccessTokenObserver.disabledInstance());
				application.warmUp();
				application.work();
				clock.advance(LIFETIME);
				response(server, METADATA, 503, "application/json", "{}");
				assertEquals(503, assertThrows(OAuthErrorResponseException.class, application::work).getStatus());
			}
		})).toList();
	}

	@TestFactory @NonNull List<@NonNull DynamicTest> aRefusedRefetchIsNeverBridged() {
		return CLIENTS.entrySet().stream().map(client -> DynamicTest.dynamicTest(client.getKey(), () -> {
			try (TestHttpsServer server = provider()) {
				RewindableClock clock = RewindableClock.fromInstant(NOW);
				Application application = client.getValue().create(server, clock, null, AccessTokenObserver.disabledInstance());
				application.warmUp();
				clock.advance(LIFETIME);
				response(server, METADATA, 403, "application/json", "{}");
				for (int n = 0; n < 2; n++)
					assertEquals(403, assertThrows(OAuthErrorResponseException.class, application::work).getStatus());
			}
		})).toList();
	}

	/** A provider that answers 403 or 400 at the first address and serves its OpenID document works without settings. */
	@TestFactory @NonNull List<@NonNull DynamicTest> aRefusedFirstAddressFallsThroughToTheOpenIdDocument() {
		return CLIENTS.entrySet().stream().map(client -> DynamicTest.dynamicTest(client.getKey(), () -> {
			try (TestHttpsServer server = provider()) {
				for (int status : new int[] {400, 403}) {
					response(server, METADATA, status, "text/html", "<p>no</p>");
					response(server, "/.well-known/openid-configuration", 200, "application/json", document(server));
					Application application = client.getValue().create(server, RewindableClock.fromInstant(NOW), null,
							AccessTokenObserver.disabledInstance());
					application.warmUp();
					application.work();
				}
				assertEquals(2, server.getHitCount(METADATA));
				assertEquals(2, server.getHitCount("/.well-known/openid-configuration"));
			}
		})).toList();
	}

	@Test void theSettingRejectsValuesOutsideItsRange() {
		for (Duration refused : List.of(Duration.ofNanos(-1), Duration.ofHours(24).plusNanos(1))) {
			assertThrows(IllegalArgumentException.class, () -> OAuthClient.withIssuer("https://issuer.example").discoveryMaximumStaleness(refused));
			assertThrows(IllegalArgumentException.class, () -> JwtAccessTokenValidator.withIssuer("https://issuer.example").discoveryMaximumStaleness(refused));
		}
	}

	@Test void aTokenIsStillValidatedWhenDiscoveryAndKeysBothHang() throws Exception {
		try (TestHttpsServer server = provider()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW);
			Application application = jwt(server, clock, JwtAccessTokenValidator.withIssuer(server.getBaseUri().toString())
					.requestTimeout(Duration.ofSeconds(2)).totalDeadline(Duration.ofSeconds(3)));
			application.warmUp();
			clock.advance(LIFETIME);
			server.script(METADATA, Script.fromTarpit());
			server.script("/jwks", Script.fromTarpit());
			application.work();
			assertEquals(2, server.getHitCount(METADATA));
			assertEquals(2, server.getHitCount("/jwks"));
		}
	}

	private static @NonNull TestHttpsServer provider() throws Exception {
		TestHttpsServer server = TestHttpsServer.start();
		response(server, METADATA, 200, "application/json", document(server));
		response(server, "/jwks", 200, "application/json", keyJson());
		response(server, "/inspect", 200, "application/json", active());
		return server;
	}

	private static @NonNull String document(@NonNull TestHttpsServer server) {
		return JsonText.object(List.of(
				Map.entry("issuer", JsonText.string(server.getBaseUri().toString())),
				Map.entry("authorization_endpoint", JsonText.string(server.uri("/authorize").toString())),
				Map.entry("token_endpoint", JsonText.string(server.uri("/token").toString())),
				Map.entry("introspection_endpoint", JsonText.string(server.uri("/inspect").toString())),
				Map.entry("jwks_uri", JsonText.string(server.uri("/jwks").toString()))));
	}

	private static OAuthClient.@NonNull Builder client(@NonNull TestHttpsServer server, @NonNull RewindableClock clock,
			@Nullable Duration maximumStaleness) {
		return OAuthClient.withIssuer(server.getBaseUri().toString()).clientId("client")
				.clientAuthentication(ClientAuthentication.fromClientSecretBasic(SECRET))
				.redirectUri(URI.create("https://app.example/callback")).clock(clock).httpClient(TestTls.httpClient())
				.discoveryMaximumStaleness(maximumStaleness);
	}

	private static @NonNull Application signIn(@NonNull TestHttpsServer server, @NonNull RewindableClock clock,
			@Nullable Duration maximumStaleness, @NonNull AccessTokenObserver observer) {
		OAuthClient client = client(server, clock, maximumStaleness).observer(observer).build();
		return new Application() {
			@Override public void work() { client.beginAuthorization(); }
			@Override public void warmUp() { client.warmUp(); }
		};
	}

	private static @NonNull Application jwt(@NonNull TestHttpsServer server, @NonNull RewindableClock clock,
			@Nullable Duration maximumStaleness, @NonNull AccessTokenObserver observer) {
		return jwt(server, clock, JwtAccessTokenValidator.withIssuer(server.getBaseUri().toString())
				.discoveryMaximumStaleness(maximumStaleness).observer(observer));
	}

	private static @NonNull Application jwt(@NonNull TestHttpsServer server, @NonNull RewindableClock clock,
			JwtAccessTokenValidator.@NonNull Builder settings) {
		String issuer = server.getBaseUri().toString();
		JwtAccessTokenValidator validator = settings.expectedAudiences(Set.of(AUD)).clock(clock).httpClient(TestTls.httpClient()).build();
		Map<String, String> claims = claims(issuer);
		claims.put("exp", Long.toString(NOW.plus(Duration.ofDays(2)).getEpochSecond()));
		String token = token(claims, "at+jwt");
		return new Application() {
			@Override public void work() { assertInstanceOf(AccessTokenValidationResult.Succeeded.class, validator.validateResult(bearer(token))); }
			@Override public void warmUp() { validator.warmUp(); }
		};
	}

	private static @NonNull Application introspection(@NonNull TestHttpsServer server, @NonNull RewindableClock clock,
			@Nullable Duration maximumStaleness, @NonNull AccessTokenObserver observer) {
		TokenIntrospectionClient client = TokenIntrospectionClient.withOAuthClient(client(server, clock, maximumStaleness).build())
				.expectedAudiences(Set.of(AUD)).observer(observer).build();
		return new Application() {
			@Override public void work() { assertInstanceOf(AccessTokenValidationResult.Succeeded.class, client.validateResult(bearer("opaque"))); }
			@Override public void warmUp() { client.warmUp(); }
		};
	}
}
