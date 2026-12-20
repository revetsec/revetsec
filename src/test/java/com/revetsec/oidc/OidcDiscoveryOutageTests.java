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

import com.revetsec.oauth.OAuthErrorResponseException;
import com.revetsec.testing.JsonText;
import com.revetsec.testing.RecordingObserver;
import com.revetsec.testing.RewindableClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** What an OIDC relying party sees of a discovery outage: sign-in carries on for the configured time. */
final class OidcDiscoveryOutageTests {
	private static final String METADATA = "/.well-known/openid-configuration";
	private static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	private static final Duration LIFETIME = Duration.ofMinutes(10);

	@Test void anOutageIsBridgedForTwelveHoursByDefault() throws Exception { bridged(null, Duration.ofHours(12)); }

	@Test void theSettingBoundsHowLongAnOutageIsBridged() throws Exception { bridged(Duration.ofHours(1), Duration.ofHours(1)); }

	private static void bridged(@Nullable Duration setting, @NonNull Duration expected) throws Exception {
		try (TestHttpsServer server = provider()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW);
			RecordingObserver<OidcObserver> events = RecordingObserver.fromInterface(OidcObserver.class);
			OidcClient client = client(server, clock).discoveryMaximumStaleness(setting).observer(events.getObserver()).build();
			client.warmUp();
			clock.advance(LIFETIME);
			server.script(METADATA, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromStatus(503)));
			client.beginAuthentication();
			assertEquals(503, assertThrows(OAuthErrorResponseException.class, client::warmUp).getStatus());
			assertEquals(2, server.getHitCount(METADATA));
			assertEquals(List.of(server.uri(METADATA)), events.getCalls("didServeStaleMetadata").stream().map(call -> call.getArgument(0)).toList());
			clock.set(NOW.plus(LIFETIME).plus(expected).minusNanos(1));
			client.beginAuthentication();
			clock.advance(Duration.ofNanos(1));
			assertEquals(503, assertThrows(OAuthErrorResponseException.class, client::beginAuthentication).getStatus());
		}
	}

	@Test void zeroStalenessFailsAsSoonAsTheDocumentExpires() throws Exception {
		try (TestHttpsServer server = provider()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW);
			OidcClient client = client(server, clock).discoveryMaximumStaleness(Duration.ZERO).build();
			client.beginAuthentication();
			clock.advance(LIFETIME);
			server.script(METADATA, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromStatus(503)));
			assertEquals(503, assertThrows(OAuthErrorResponseException.class, client::beginAuthentication).getStatus());
		}
	}

	@Test void aRefusedRefetchIsNeverBridged() throws Exception {
		try (TestHttpsServer server = provider()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW);
			OidcClient client = client(server, clock).build();
			client.beginAuthentication();
			clock.advance(LIFETIME);
			server.script(METADATA, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromStatus(404)));
			for (int n = 0; n < 2; n++)
				assertEquals(404, assertThrows(OAuthErrorResponseException.class, client::beginAuthentication).getStatus());
		}
	}

	@Test void theSettingRejectsValuesOutsideItsRange() {
		for (Duration refused : List.of(Duration.ofNanos(-1), Duration.ofHours(24).plusNanos(1)))
			assertThrows(IllegalArgumentException.class, () -> OidcClient.withIssuer("https://issuer.example").discoveryMaximumStaleness(refused));
	}

	private static @NonNull TestHttpsServer provider() throws Exception {
		TestHttpsServer server = TestHttpsServer.start();
		server.script(METADATA, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200, JsonText.object(List.of(
				Map.entry("issuer", JsonText.string(server.getBaseUri().toString())),
				Map.entry("authorization_endpoint", JsonText.string(server.uri("/authorize").toString())),
				Map.entry("token_endpoint", JsonText.string(server.uri("/token").toString())),
				Map.entry("jwks_uri", JsonText.string(server.uri("/jwks").toString())),
				Map.entry("response_types_supported", JsonText.stringArray(List.of("code"))),
				Map.entry("subject_types_supported", JsonText.stringArray(List.of("public"))),
				Map.entry("id_token_signing_alg_values_supported", JsonText.stringArray(List.of("RS256"))))))));
		server.script("/jwks", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
				TestJwk.withFixture(TestJwk.Fixture.IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toKeySetJson())));
		return server;
	}

	private static OidcClient.@NonNull Builder client(@NonNull TestHttpsServer server, @NonNull RewindableClock clock) {
		return OidcClient.withIssuer(server.getBaseUri().toString()).clientId("client")
				.redirectUri(URI.create("https://app.example/callback")).clock(clock).httpClient(TestTls.httpClient());
	}
}
