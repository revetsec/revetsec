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

import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import org.jspecify.annotations.NonNull;

import com.revetsec.OutboundUriPolicy;
import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.FormUrlEncoding;
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchange;
import com.revetsec.internal.oauth.DiscoveryBackoff;
import com.revetsec.testing.RewindableClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestSealers;
import com.revetsec.testing.TestTls;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class AuthorizationServerDiscoveryTests {
	private static final String RFC_PATH = "/.well-known/oauth-authorization-server/tenant";
	private static final String OIDC_INSERTED = "/.well-known/openid-configuration/tenant";
	private static final String OIDC_APPENDED = "/tenant/.well-known/openid-configuration";
	private static final URI CALLBACK = URI.create("https://app.example/callback");

	@Test
	void tokenOnlyServersSupportClientCredentialsThroughManualAndDiscoveredMetadata() throws Exception {
		try (var server = TestHttpsServer.start()) {
			String issuer = server.uri("/tenant").toString();
			var metadata = AuthorizationServerMetadata.withIssuer(issuer).tokenEndpoint(server.uri("/token")).build();
			assertTrue(metadata.getBrowserAuthorizationEndpoint().isEmpty());
			assertTrue(metadata.getDeviceAuthorizationEndpoint().isEmpty());
			String document = "{\"issuer\":\"" + issuer + "\",\"token_endpoint\":\"" + server.uri("/token")
					+ "\",\"grant_types_supported\":[\"client_credentials\"]}";
			server.script(RFC_PATH, TestHttpsServer.Script.fromResponse(json(200, document)));
			server.script("/token", TestHttpsServer.Script.fromResponse(json(200,
					"{\"access_token\":\"issued\",\"token_type\":\"Bearer\"}")));
			var options = TokenRequestOptions.builder().build();
			for (boolean discover : List.of(false, true)) {
				var builder = discover ? OAuthClient.withIssuer(issuer) : OAuthClient.withAuthorizationServerMetadata(metadata);
				var client = builder.clientId("service").clientAuthentication(ClientAuthentication.fromClientSecretBasic("fixture"))
						.httpClient(TestTls.httpClient()).redirectUri(CALLBACK).build();
				assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestClientCredentialsResult(options));
				if (discover) {
					assertEquals(OAuthException.Reason.METADATA_INVALID,
							assertThrows(OAuthValidationException.class, client::beginAuthorization).getReason());
				} else {
					assertThrows(IllegalStateException.class, client::beginAuthorization);
				}
				assertThrows(IllegalStateException.class, () -> client.beginDeviceAuthorizationResult(options));
			}
			assertEquals(1, server.getHitCount(RFC_PATH));
			assertEquals(2, server.getHitCount("/token"));
		}
	}

	@Test
	void retryAfterExtendsSharedDiscoveryBackoffBeyondTheLocalCooldown() throws Exception {
		try (var server = TestHttpsServer.start()) {
			String issuer = server.uri("/tenant").toString();
			server.script(RFC_PATH, TestHttpsServer.Script.fromSequence(List.of(
					TestHttpsServer.Response.withStatus(503).header("Content-Type", "application/json").header("Retry-After", "60")
							.body("{}").build(),
					json(200, metadata(server, issuer, server.uri("/token"))))));
			var client = OAuthClient.withIssuer(issuer).clientId("client").clientAuthentication(ClientAuthentication.noneInstance())
					.httpClient(TestTls.httpClient()).discoveryCooldown(Duration.ofSeconds(1)).build();
			var failure = assertThrows(OAuthErrorResponseException.class, client::warmUp);
			assertEquals(Duration.ofSeconds(60), failure.getRetryAfter().orElseThrow());
			Thread.sleep(1_100);
			var cached = assertThrows(OAuthErrorResponseException.class, client::warmUp);
			assertEquals(503, cached.getStatus());
			Duration remaining = cached.getRetryAfter().orElseThrow();
			assertTrue(remaining.compareTo(Duration.ofSeconds(59)) <= 0 && !remaining.isNegative());
			assertEquals(1, server.getHitCount(RFC_PATH));
		}
	}

	@Test
	void discoveryCapsLongRetryHintsAndKeepsLocalBackoffForShorterHints() {
		Duration cooldown = Duration.ofSeconds(30);
		var excessive = OAuthErrorResponseException.fromMetadataResponse(429, Optional.of(Duration.ofSeconds(Long.MAX_VALUE)));
		assertEquals(Duration.ofMinutes(10).toNanos(), DiscoveryBackoff.delayNanos(cooldown, 1, excessive));
		var shorter = OAuthErrorResponseException.fromMetadataResponse(503, Optional.of(Duration.ofSeconds(3)));
		assertEquals(Duration.ofSeconds(60).toNanos(), DiscoveryBackoff.delayNanos(cooldown, 2, shorter));
	}

	@Test
	void trailingIssuerSlashIsRemovedOnlyForInsertedWellKnownPaths() {
		assertEquals(List.of(
				URI.create("https://issuer.example/.well-known/oauth-authorization-server/tenant"),
				URI.create("https://issuer.example/.well-known/openid-configuration/tenant"),
				URI.create("https://issuer.example/tenant/.well-known/openid-configuration")),
				AuthorizationServerCache.candidates(URI.create("https://issuer.example/tenant/")));
	}

	@Test
	void pathIssuerUsesMcpOrderAndCachesSuccessfulDocument() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String issuer = server.uri("/tenant").toString();
			server.script(OIDC_INSERTED, TestHttpsServer.Script.fromResponse(
					TestHttpsServer.Response.fromStatus(405)));
			server.script(OIDC_APPENDED, TestHttpsServer.Script.fromResponse(json(200, metadata(server, issuer,
					server.uri("/token-a")))));
			OAuthClient client = OAuthClient.withIssuer(issuer).clientId("client")
					.clientAuthentication(ClientAuthentication.noneInstance()).redirectUri(CALLBACK)
					.httpClient(TestTls.httpClient()).build();
			assertTrue(server.getRequests().isEmpty());
			client.warmUp();
			client.warmUp();
			assertEquals(1, server.getHitCount(RFC_PATH));
			assertEquals(1, server.getHitCount(OIDC_INSERTED));
			assertEquals(1, server.getHitCount(OIDC_APPENDED));
		}
	}

	@Test
	void monotonicDeadlineExpiresMetadataWithAFrozenWallClock() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			URI issuer = server.uri("/tenant");
			var policy = OutboundUriPolicy.defaultInstance();
			var clock = RewindableClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			var nanos = new AtomicLong(Long.MAX_VALUE - Duration.ofSeconds(30).toNanos());
			var cache = new AuthorizationServerCache(issuer, HttpExchange.fromHttpClient(TestTls.httpClient(), policy, false),
					policy, false, Duration.ofSeconds(10), clock, OAuthObserver.disabledInstance(), Duration.ofSeconds(30),
					Duration.ofSeconds(30), Duration.ofSeconds(60), Duration.ofSeconds(30), Duration.ZERO, nanos::get);
			server.script(RFC_PATH, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200)
					.header("Content-Type", "application/json").header("Cache-Control", "max-age=3600")
					.body(metadata(server, issuer.toString(), server.uri("/token"))).build()));
			var first = cache.get(Deadline.fromNow(Duration.ofSeconds(10)));

			nanos.addAndGet(Duration.ofSeconds(60).toNanos() - 1);
			assertSame(first, cache.get(Deadline.fromNow(Duration.ofSeconds(10))));
			assertEquals(1, server.getHitCount(RFC_PATH));
			nanos.incrementAndGet();
			assertNotSame(first, cache.get(Deadline.fromNow(Duration.ofSeconds(10))));
			assertEquals(2, server.getHitCount(RFC_PATH));
		}
	}

	@Test
	void clockRollbackInvalidatesCachedAuthorizationServerMetadata() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String issuer = server.uri("/tenant").toString();
			RewindableClock clock = RewindableClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			server.script(RFC_PATH, TestHttpsServer.Script.fromResponse(json(200,
					metadata(server, issuer, server.uri("/token-a")))));
			OAuthClient client = OAuthClient.withIssuer(issuer).clientId("client")
					.clientAuthentication(ClientAuthentication.noneInstance())
					.httpClient(TestTls.httpClient()).clock(clock)
					.minimumTimeToLive(Duration.ofSeconds(30)).defaultTimeToLive(Duration.ofSeconds(30))
					.maximumTimeToLive(Duration.ofMinutes(1)).discoveryCooldown(Duration.ofSeconds(1)).build();
			client.warmUp();
			assertEquals(1, server.getHitCount(RFC_PATH));
			clock.rewind(Duration.ofSeconds(1));
			server.script(RFC_PATH, TestHttpsServer.Script.fromResponse(json(200,
					metadata(server, issuer, server.uri("/token-b")))));
			client.warmUp();
			assertEquals(2, server.getHitCount(RFC_PATH));
			clock.advance(Duration.ofSeconds(1));
			client.warmUp();
			assertEquals(2, server.getHitCount(RFC_PATH));
		}
	}

	@Test
	void discoveryStopsAfterTwoFreshnessDrivenFlightsInOneCooldownWindow() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String issuer = server.uri("/tenant").toString();
			server.script(RFC_PATH, TestHttpsServer.Script.fromResponse(json(200,
					metadata(server, issuer, server.uri("/token")))));
			RewindableClock clock = RewindableClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			OAuthClient client = OAuthClient.withIssuer(issuer).clientId("client")
					.clientAuthentication(ClientAuthentication.noneInstance())
					.httpClient(TestTls.httpClient()).clock(clock)
					.minimumTimeToLive(Duration.ofSeconds(30)).defaultTimeToLive(Duration.ofSeconds(30))
					.maximumTimeToLive(Duration.ofMinutes(1)).discoveryCooldown(Duration.ofSeconds(10)).build();
			client.warmUp();
			clock.advance(Duration.ofSeconds(31));
			client.warmUp();
			clock.advance(Duration.ofSeconds(31));
			assertEquals(OAuthException.Reason.ATTEMPT_LIMIT,
					assertThrows(OAuthTransportException.class, client::warmUp).getReason());
			assertEquals(2, server.getHitCount(RFC_PATH));
		}
	}

	@Test
	void failedDiscoveryIsBackedOffWithoutAnotherAuthorizationServerRequest() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String issuer = server.uri("/tenant").toString();
			server.script(RFC_PATH, TestHttpsServer.Script.fromResponse(json(503,
					"{\"error\":\"temporarily_unavailable\"}")));
			OAuthClient client = OAuthClient.withIssuer(issuer).clientId("client")
					.clientAuthentication(ClientAuthentication.noneInstance())
					.httpClient(TestTls.httpClient()).discoveryCooldown(Duration.ofSeconds(10)).build();
			for (int attempt = 0; attempt < 2; attempt++)
				assertEquals(503, assertThrows(OAuthErrorResponseException.class, client::warmUp).getStatus());
			assertEquals(1, server.getHitCount(RFC_PATH));
		}
	}

	@Test
	void invalidSuccessfulDocumentTerminatesFallback() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String issuer = server.uri("/tenant").toString();
			server.script(RFC_PATH, TestHttpsServer.Script.fromResponse(json(200,
					metadata(server, "https://other.example", server.uri("/token")))));
			server.script(OIDC_INSERTED, TestHttpsServer.Script.fromResponse(json(200,
					metadata(server, issuer, server.uri("/token")))));
			OAuthClient client = OAuthClient.withIssuer(issuer).clientId("client")
					.clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient()).build();
			assertEquals(OAuthException.Reason.ISSUER_MISMATCH,
					assertThrows(OAuthConfigurationException.class, client::warmUp).getReason());
			assertEquals(1, server.getHitCount(RFC_PATH));
			assertEquals(0, server.getHitCount(OIDC_INSERTED));
		}
	}

	@Test
	void metadataRedirectIsNeverFollowedOrTreatedAsFallback() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String issuer = server.uri("/tenant").toString();
			server.script(RFC_PATH, TestHttpsServer.Script.fromRedirect(302, server.uri("/target").toString()));
			server.script("/target", TestHttpsServer.Script.fromResponse(json(200,
					metadata(server, issuer, server.uri("/token")))));
			OAuthClient client = OAuthClient.withIssuer(issuer).clientId("client")
					.clientAuthentication(ClientAuthentication.noneInstance())
					.httpClient(TestTls.httpClient()).build();
			assertEquals(OAuthException.Reason.REDIRECT_NOT_FOLLOWED,
					assertThrows(OAuthResponseException.class, client::warmUp).getReason());
			assertEquals(1, server.getHitCount(RFC_PATH));
			assertEquals(0, server.getHitCount("/target"));
			assertEquals(0, server.getHitCount(OIDC_INSERTED));
		}
	}

	@Test
	void changedTokenEndpointAfterBeginFailsBeforeCodePost() throws Exception {
		verifyBrowserEndpointDrift(false);
	}

	@Test
	void browserEndpointRemovedAfterBeginFailsBeforeCodePost() throws Exception {
		verifyBrowserEndpointDrift(true);
	}

	private static void verifyBrowserEndpointDrift(boolean removeBrowser) throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String issuer = server.uri("/tenant").toString();
			RewindableClock clock = RewindableClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			server.script(RFC_PATH, TestHttpsServer.Script.fromResponse(json(200,
					metadata(server, issuer, server.uri("/token-a")))));
			OAuthClient client = OAuthClient.withIssuer(issuer).clientId("client")
					.clientAuthentication(ClientAuthentication.noneInstance()).redirectUri(CALLBACK)
					.httpClient(TestTls.httpClient()).clock(clock)
					.minimumTimeToLive(Duration.ofSeconds(30)).defaultTimeToLive(Duration.ofSeconds(30))
					.maximumTimeToLive(Duration.ofMinutes(1)).discoveryCooldown(Duration.ofSeconds(1)).build();
			AuthorizationRedirect redirect = client.beginAuthorization();
			StateSealer sealer = StateSealer.withActiveKey(TestSealers.fixedKey("discovery"))
					.clock(clock).build();
			String sealed = redirect.getPendingAuthorization().toSealedForm(sealer, "provider");
			String state = QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValues("state").get(0);
			clock.advance(Duration.ofSeconds(31));
			String refreshed = removeBrowser
					? metadata(server, issuer, server.uri("/token-a")).replace("authorization_endpoint", "device_authorization_endpoint")
					: metadata(server, issuer, server.uri("/token-b"));
			server.script(RFC_PATH, TestHttpsServer.Script.fromResponse(json(200, refreshed)));
			assertEquals(OAuthException.Reason.METADATA_ENDPOINT_DRIFT,
					assertThrows(OAuthValidationException.class, () -> client.completeAuthorizationResult(
							assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + state + "&code=secret-code")).getResponse(),
							PendingAuthorizationSource.fromSealedForm(sealed, sealer, "provider"), CALLBACK))
							.getReason());
			assertEquals(0, server.getHitCount("/token-a"));
			assertEquals(0, server.getHitCount("/token-b"));
			assertEquals(2, server.getHitCount(RFC_PATH));
		}
	}

	@Test
	void freshClientRejectsMissingAdvertisedIssuerBeforeAnyDiscoveryRequest() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			AuthorizationServerMetadata google;
			try (InputStream input = AuthorizationServerDiscoveryTests.class.getResourceAsStream(
					"/fixtures/google/2026-09-28/openid-configuration.json")) {
				google = assertInstanceOf(AuthorizationServerMetadataParseResult.Succeeded.class, AuthorizationServerMetadata.fromJsonResult("https://accounts.google.com",
						new String(java.util.Objects.requireNonNull(input).readAllBytes(), StandardCharsets.UTF_8))).getMetadata();
			}
			assertTrue(google.isAuthorizationResponseIssuerSupported());
			String issuer = server.uri("/tenant").toString();
			String document = metadata(server, issuer, server.uri("/token"));
			document = document.substring(0, document.length() - 1)
					+ ",\"authorization_response_iss_parameter_supported\":"
					+ google.isAuthorizationResponseIssuerSupported() + "}";
			server.script(RFC_PATH, TestHttpsServer.Script.fromResponse(json(200, document)));
			RewindableClock clock = RewindableClock.fromInstant(Instant.parse("2026-09-28T12:00:00Z"));
			OAuthClient first = OAuthClient.withIssuer(issuer).clientId("client")
					.clientAuthentication(ClientAuthentication.noneInstance()).redirectUri(CALLBACK)
					.httpClient(TestTls.httpClient()).clock(clock)
					.minimumTimeToLive(Duration.ofSeconds(30)).defaultTimeToLive(Duration.ofSeconds(30))
					.maximumTimeToLive(Duration.ofMinutes(1)).discoveryCooldown(Duration.ofSeconds(1)).build();
			PendingAuthorization pending = first.beginAuthorization().getPendingAuthorization();
			StateSealer sealer = StateSealer.withActiveKey(TestSealers.fixedKey("google-iss"))
					.clock(clock).build();
			String sealed = pending.toSealedForm(sealer, "provider");
			clock.advance(Duration.ofSeconds(31));
			OAuthClient fresh = OAuthClient.withIssuer(issuer).clientId("client")
					.clientAuthentication(ClientAuthentication.noneInstance()).redirectUri(CALLBACK)
					.httpClient(TestTls.httpClient()).clock(clock).build();
			int before = server.getRequests().size();
			assertEquals(OAuthException.Reason.ISSUER_MISSING,
					assertInstanceOf(AuthorizationCompletionResult.Rejected.class, fresh.completeAuthorizationResult(
							assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + pending.state() + "&code=code")).getResponse(),
							PendingAuthorizationSource.fromSealedForm(sealed, sealer, "provider"), CALLBACK))
							.getReason());
			assertEquals(before, server.getRequests().size());
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	private static @NonNull String metadata(@NonNull TestHttpsServer server, @NonNull String issuer, @NonNull URI tokenEndpoint) {
		return "{\"issuer\":\"" + issuer + "\",\"authorization_endpoint\":\""
				+ server.uri("/authorize") + "\",\"token_endpoint\":\"" + tokenEndpoint + "\"}";
	}

	private static TestHttpsServer.@NonNull Response json(int status, @NonNull String body) {
		return TestHttpsServer.Response.withStatus(status).header("Content-Type", "application/json")
				.body(body).build();
	}
    @Test void discoveredUnsafeOptionalResourceEndpointsBlockBrowserClientWarmUp() throws Exception {
        try(TestHttpsServer server=TestHttpsServer.start()) {
            String issuer=server.uri("/tenant").toString();
            for(String field:new String[]{"jwks_uri","introspection_endpoint"}) {
                String base=metadata(server,issuer,server.uri("/token"));
                server.script(RFC_PATH,TestHttpsServer.Script.fromResponse(json(200,base.substring(0,base.length()-1)+",\""+field+"\":\"http://10.0.0.1/private\"}")));
                OAuthClient client=OAuthClient.withIssuer(issuer).clientId("client").clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient()).build();
                assertEquals(OAuthException.Reason.METADATA_INVALID,assertThrows(OAuthValidationException.class,client::warmUp).getReason());
                assertEquals(0,server.getHitCount("/token"));
            }
            assertEquals(2,server.getHitCount(RFC_PATH));
        }
    }

}
