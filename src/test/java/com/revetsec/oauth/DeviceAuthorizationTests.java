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

import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestJwk;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

final class DeviceAuthorizationTests {
	private static final String INSTRUCTIONS = "{\"device_code\":\"device-credential\",\"user_code\":\"AB-C9\","
			+ "\"verification_uri\":\"https://verify.example/enter\",\"verification_uri_complete\":\"https://verify.example/enter?code=AB-C9\","
			+ "\"expires_in\":600,\"interval\":1}";
	private static final String TOKENS = "{\"access_token\":\"issued\",\"token_type\":\"Bearer\",\"scope\":\"read\"}";

	@Test void publicClientCanDiscoverADeviceOnlyServerAndCompleteTheGrant() throws Exception {
		try (var server = TestHttpsServer.start()) {
			String metadata = "{\"issuer\":\"" + server.getBaseUri() + "\",\"token_endpoint\":\"" + server.uri("/token")
					+ "\",\"device_authorization_endpoint\":\"" + server.uri("/device") + "\"}";
			server.script("/.well-known/oauth-authorization-server", TestHttpsServer.Script.fromResponse(json(200, metadata)));
			server.script("/device", TestHttpsServer.Script.fromResponse(json(200, INSTRUCTIONS)));
			server.script("/token", TestHttpsServer.Script.fromResponse(json(200, TOKENS)));
			var client = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId("terminal")
					.clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient()).build();
			var result = client.beginDeviceAuthorizationResult(TokenRequestOptions.builder().scopes(Set.of("read")).build());
			var authorization = assertInstanceOf(DeviceAuthorizationResult.Started.class, result).getAuthorization();
			assertEquals("AB-C9", authorization.getUserCode());
			assertEquals("https://verify.example/enter", authorization.getVerificationUri().toString());
			assertTrue(authorization.getVerificationUriComplete().isPresent());
			assertFalse((authorization.toString() + result).contains("AB-C9"));
			assertFalse(authorization.toString().contains("device-credential"));
			var form = QueryParameters.parse(server.getRequests("/device").get(0).getBodyAsString());
			assertEquals(List.of("terminal"), form.getValues("client_id"));
			assertEquals(List.of("read"), form.getValues("scope"));
			assertEquals(0, server.getHitCount("/token"));
			var waiting = assertInstanceOf(DeviceTokenPollResult.Retryable.class, authorization.pollResult());
			TimeUnit.NANOSECONDS.sleep(waiting.getRetryAfter().toNanos());
			assertEquals("issued", assertInstanceOf(DeviceTokenPollResult.Succeeded.class, authorization.pollResult())
					.getTokens().getAccessToken().getValue());
			var tokenForm = QueryParameters.parse(server.getRequests("/token").get(0).getBodyAsString());
			assertEquals(List.of("device-credential"), tokenForm.getValues("device_code"));
			assertEquals(List.of("urn:ietf:params:oauth:grant-type:device_code"), tokenForm.getValues("grant_type"));
			assertEquals(List.of("terminal"), tokenForm.getValues("client_id"));
			assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, authorization.pollResult()).getReason());
		}
	}

	@Test void interruptionBeforeTheTokenPostLeavesTheGrantAvailable() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(json(200, TOKENS)));
			var now = new AtomicLong();
			var metadata = metadata(server);
			var interruptAtSubmission = new AtomicBoolean();
			var preparingTokenRequest = new AtomicBoolean();
			var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("terminal")
					.clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient())
					.observer(new OAuthObserver() {
						@Override public void willRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri) {
							preparingTokenRequest.set(endpoint == OAuthEndpoint.TOKEN);
						}
					}).build();
			var grant = new DeviceAuthorization(client, metadata, Set.of("read"), "secret", "code",
					URI.create("https://verify.example"), null, Duration.ofMinutes(2), Duration.ofSeconds(5), now.get(), () -> {
						if (preparingTokenRequest.get() && interruptAtSubmission.getAndSet(false))
							Thread.currentThread().interrupt();
						return now.get();
					});
			advance(now, 5);
			Thread.currentThread().interrupt();
			try {
				assertEquals(OAuthException.Reason.INTERRUPTED,
						assertThrows(OAuthTransportException.class, grant::pollResult).getReason());
				assertTrue(Thread.currentThread().isInterrupted());
			} finally { Thread.interrupted(); }
			preparingTokenRequest.set(false);
			interruptAtSubmission.set(true);
			try {
				assertEquals(OAuthException.Reason.INTERRUPTED,
						assertThrows(OAuthTransportException.class, grant::pollResult).getReason());
				assertTrue(Thread.currentThread().isInterrupted());
			} finally { Thread.interrupted(); }
			assertEquals(0, server.getHitCount("/token"));
			assertInstanceOf(DeviceTokenPollResult.Succeeded.class, grant.pollResult());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void unavailableSigningKeyPreservesTheGrantAndItsSlowDownInterval() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(error("slow_down"), json(200, TOKENS))));
			var metadata = AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
					.deviceAuthorizationEndpoint(server.uri("/device")).tokenEndpoint(server.uri("/token"))
					.tokenEndpointAuthMethodsSupported(Set.of("private_key_jwt")).build();
			var fixture = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
			var key = ClientAssertionSigningKey.withSigner(JwsSigner.fromRsaKeyPair(
					fixture.getPrivateKey(), fixture.getPublicKey(), JwsAlgorithm.PS256)).keyId("fixture").build();
			var unavailable = new AtomicBoolean();
			var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("terminal")
					.clientAuthentication(ClientAuthentication.fromPrivateKeyJwt(budget -> {
						if (unavailable.get()) throw new IllegalStateException("fixture key offline");
						return key;
					})).httpClient(TestTls.httpClient()).build();
			var now = new AtomicLong();
			var grant = timed(client, metadata, now);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.SLOW_DOWN, 10);
			advance(now, 10);
			unavailable.set(true);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.CLIENT_ASSERTION_UNAVAILABLE, 10);
			assertEquals(1, server.getHitCount("/token"));
			unavailable.set(false);
			advance(now, 9);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.INTERVAL_NOT_ELAPSED, 1);
			advance(now, 1);
			assertInstanceOf(DeviceTokenPollResult.Succeeded.class, grant.pollResult());
			assertEquals(2, server.getHitCount("/token"));
			var form = QueryParameters.parse(server.getRequests("/token").get(1).getBodyAsString());
			assertEquals(List.of("secret"), form.getValues("device_code"));
		}
	}

	@Test void aClockOutagePreservesTheGrantAndProviderOutcome() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var metadata = metadata(server);
			var unavailable = new AtomicBoolean(true);
			var clock = new java.time.Clock() {
				@Override public java.time.@NonNull ZoneId getZone() { return java.time.ZoneOffset.UTC; }
				@Override public java.time.@NonNull Clock withZone(java.time.@NonNull ZoneId zone) { return this; }
				@Override public @NonNull Instant instant() {
					if (unavailable.get()) throw new IllegalStateException("private clock diagnostic");
					return Instant.EPOCH;
				}
			};
			var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("terminal")
					.clientAuthentication(ClientAuthentication.noneInstance()).clock(clock).httpClient(TestTls.httpClient())
					.observer(new OAuthObserver() {
						@Override public void didRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri, @NonNull Integer status, @NonNull Duration elapsed) {
							if (endpoint == OAuthEndpoint.TOKEN) unavailable.set(true);
						}
					}).build();
			String pending = "{\"error\":\"authorization_pending\"}";
			String date = "Sat, 28 Nov 2026 00:00:09 GMT";
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					TestHttpsServer.Response.withStatus(400).header("Content-Type", "application/json")
							.header("Retry-After", "15").body(pending).build(),
					TestHttpsServer.Response.withStatus(400).header("Content-Type", "application/json")
							.header("Retry-After", date).body(pending).build(),
					TestHttpsServer.Response.withStatus(200).header("Content-Type", "application/json")
							.header("Retry-After", date).body(TOKENS).build())));
			var now = new AtomicLong();
			var grant = timed(client, metadata, now);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.CLOCK_UNAVAILABLE, 5);
			assertEquals(0, server.getHitCount("/token"));
			unavailable.set(false);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 15);
			unavailable.set(false);
			advance(now, 15);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 5);
			unavailable.set(false);
			advance(now, 5);
			assertEquals("issued", assertInstanceOf(DeviceTokenPollResult.Succeeded.class, grant.pollResult())
					.getTokens().getAccessToken().getValue());
			assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
			assertEquals(3, server.getHitCount("/token"));
		}
	}

	@Test void interruptionAfterTheTokenPostClosesTheGrant() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var held = TestHttpsServer.HeldScript.fromResponse(json(200, TOKENS));
			server.script("/token", held);
			var now = new AtomicLong();
			var grant = timed(server, now);
			advance(now, 5);
			var poll = new FutureTask<>(() -> {
				var failure = assertThrows(OAuthTransportException.class, grant::pollResult);
				assertTrue(Thread.currentThread().isInterrupted());
				return failure.getReason();
			});
			var worker = new Thread(poll);
			try {
				worker.start();
				assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(5)));
				worker.interrupt();
				assertEquals(OAuthException.Reason.INTERRUPTED, poll.get(5, TimeUnit.SECONDS));
				assertEquals(DeviceTokenPollResult.Reason.FINISHED,
						assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
				assertEquals(1, server.getHitCount("/token"));
			} finally {
				held.release(); worker.interrupt(); worker.join(5000);
			}
		}
	}

	@Test void pendingSlowDownDenialAndLocalExpiryHonorTheMonotonicSchedule() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					error("authorization_pending"), error("slow_down"), error("slow_down"), error("access_denied"))));
			AtomicLong now = new AtomicLong();
			var authorization = timed(server, now);
			assertRetry(authorization, DeviceTokenPollResult.RetryReason.INTERVAL_NOT_ELAPSED, 5);
			advance(now, 5);
			assertRetry(authorization, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 5);
			advance(now, 5);
			assertRetry(authorization, DeviceTokenPollResult.RetryReason.SLOW_DOWN, 10);
			advance(now, 9);
			assertRetry(authorization, DeviceTokenPollResult.RetryReason.INTERVAL_NOT_ELAPSED, 1);
			assertEquals(2, server.getHitCount("/token"));
			advance(now, 1);
			assertRetry(authorization, DeviceTokenPollResult.RetryReason.SLOW_DOWN, 15);
			advance(now, 15);
			assertEquals(OAuthEndpointError.ACCESS_DENIED, assertInstanceOf(DeviceTokenPollResult.Rejected.class, authorization.pollResult()).getError());
			assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, authorization.pollResult()).getReason());
			// A later cancellation leaves a closed grant's reason unchanged.
			authorization.cancel();
			assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, authorization.pollResult()).getReason());
			var expired = timed(server, now);
			advance(now, 120);
			assertEquals(DeviceTokenPollResult.Reason.EXPIRED, assertInstanceOf(DeviceTokenPollResult.Closed.class, expired.pollResult()).getReason());
			expired.cancel();
			assertEquals(DeviceTokenPollResult.Reason.EXPIRED, assertInstanceOf(DeviceTokenPollResult.Closed.class, expired.pollResult()).getReason());
			assertEquals(4, server.getHitCount("/token"));
		}
	}

	@Test void entraDeviceCancellationIsATerminalAccessDenial() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(error("authorization_declined")));
			var now = new AtomicLong();
			var grant = timed(server, now);
			advance(now, 5);
			assertEquals(OAuthEndpointError.ACCESS_DENIED,
					assertInstanceOf(DeviceTokenPollResult.Rejected.class, grant.pollResult()).getError());
			assertEquals(DeviceTokenPollResult.Reason.FINISHED,
					assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void deviceRequestUsesConfiguredAuthenticationAndChecksInstructions() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/device", TestHttpsServer.Script.fromSequence(List.of(
					error("invalid_client"), json(200, INSTRUCTIONS.replace("https://verify.example/enter", "file:///example")),
					json(200, INSTRUCTIONS.replace("\"interval\":1", "\"interval\":1.5")),
					json(200, INSTRUCTIONS.replace(",\"interval\":1", "")))));
			var client = client(metadata(server));
			var options = TokenRequestOptions.builder().build();
			assertEquals(OAuthEndpointError.INVALID_CLIENT, assertInstanceOf(DeviceAuthorizationResult.Rejected.class,
					client.beginDeviceAuthorizationResult(options)).getError());
			assertEquals(OAuthException.Reason.ENDPOINT_RESPONSE_MALFORMED,
					assertThrows(OAuthResponseException.class, () -> client.beginDeviceAuthorizationResult(options)).getReason());
			assertThrows(OAuthResponseException.class, () -> client.beginDeviceAuthorizationResult(options));
			var started = assertInstanceOf(DeviceAuthorizationResult.Started.class, client.beginDeviceAuthorizationResult(options)).getAuthorization();
			assertTrue(assertInstanceOf(DeviceTokenPollResult.Retryable.class, started.pollResult()).getRetryAfter().compareTo(Duration.ofSeconds(4)) > 0);
			assertTrue(server.getRequests("/device").get(0).getHeader("Authorization").orElseThrow().startsWith("Basic "));
			started.cancel();
			assertEquals(DeviceTokenPollResult.Reason.CANCELLED, assertInstanceOf(DeviceTokenPollResult.Closed.class, started.pollResult()).getReason());
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	// GitHub reports a disabled device flow this way.
	@Test void aDeviceRequestErrorSentWithHttp200IsARejection() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = client(metadata(server));
			var options = TokenRequestOptions.builder().build();
			for (var example : Map.of("{\"error\":\"device_flow_disabled\",\"error_uri\":\"https://docs.example/\"}", OAuthEndpointError.UNRECOGNIZED,
					"{\"error\":\"unauthorized_client\",\"device_code\":\"\"}", OAuthEndpointError.UNAUTHORIZED_CLIENT).entrySet()) {
				server.script("/device", TestHttpsServer.Script.fromResponse(json(200, example.getKey())));
				assertEquals(example.getValue(), assertInstanceOf(DeviceAuthorizationResult.Rejected.class,
						client.beginDeviceAuthorizationResult(options)).getError());
			}
			server.script("/device", TestHttpsServer.Script.fromResponse(json(200, "{\"error\":\"temporarily_unavailable\"}")));
			assertTrue(assertThrows(OAuthErrorResponseException.class, () -> client.beginDeviceAuthorizationResult(options)).isTemporaryCondition());
			// An error beside device instructions or a token, or one that names nothing, is contradictory.
			for (String body : List.of("{\"error\":\"unauthorized_client\"," + INSTRUCTIONS.substring(1), "{\"error\":null," + INSTRUCTIONS.substring(1),
					"{\"error\":\"unauthorized_client\"," + TOKENS.substring(1), "{\"error\":\"\"}", "{\"error\":1}", "{}", "[]")) {
				server.script("/device", TestHttpsServer.Script.fromResponse(json(200, body)));
				assertEquals(OAuthException.Reason.ENDPOINT_RESPONSE_MALFORMED, assertThrows(OAuthResponseException.class,
						() -> client.beginDeviceAuthorizationResult(options), body).getReason());
			}
		}
	}

	@Test void deviceRequestReservesTheDeviceCodeAndSendsRequestResourcesWithUnencodedBasic() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/device", TestHttpsServer.Script.fromResponse(json(200, INSTRUCTIONS)));
			var notices = new AtomicLong();
			var client = OAuthClient.withAuthorizationServerMetadata(metadata(server)).clientId("terminal")
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic("fixture+secret", ClientSecretBasicEncoding.UNENCODED))
					.resources(List.of(URI.create("https://api.example/default")))
					.observer(new OAuthObserver() {
						@Override public void didUseUnencodedBasic() { notices.incrementAndGet(); }
					}).httpClient(TestTls.httpClient()).build();
			assertEquals(1, notices.get());
			// The device code belongs to token polling, so an application cannot add one to the start request.
			assertThrows(IllegalArgumentException.class, () -> client.beginDeviceAuthorizationResult(
					TokenRequestOptions.builder().additionalParameters(Map.of("device_code", "application-value")).build()));
			assertEquals(0, server.getHitCount("/device"));
			assertEquals(1, notices.get());
			// Request resources replace the client's; the secret is sent without form encoding, as configured.
			var grant = assertInstanceOf(DeviceAuthorizationResult.Started.class, client.beginDeviceAuthorizationResult(
					TokenRequestOptions.builder().resources(List.of(URI.create("https://api.example/other"))).build())).getAuthorization();
			grant.cancel();
			var request = server.getRequests("/device").get(0);
			assertEquals(List.of("https://api.example/other"), QueryParameters.parse(request.getBodyAsString()).getValues("resource"));
			assertEquals("Basic " + Base64.getEncoder().encodeToString("terminal:fixture+secret".getBytes(StandardCharsets.UTF_8)),
					request.getHeader("Authorization").orElseThrow());
			assertEquals(2, notices.get());
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void temporaryDiscoveryFailurePreservesTheGrantUntilPollingCanResume() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId("terminal")
					.clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient())
					.discoveryCooldown(Duration.ofSeconds(1)).build();
			var now = new AtomicLong();
			var grant = timed(client, metadata(server), now);
			String document = "{\"issuer\":\"" + server.getBaseUri() + "\",\"token_endpoint\":\"" + server.uri("/token")
					+ "\",\"device_authorization_endpoint\":\"" + server.uri("/device") + "\"}";
			server.script("/.well-known/oauth-authorization-server", TestHttpsServer.Script.fromSequence(List.of(
					json(503, "{}"), json(200, document))));
			server.script("/token", TestHttpsServer.Script.fromResponse(json(200, TOKENS)));
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.DISCOVERY_UNAVAILABLE, 5);
			assertEquals(0, server.getHitCount("/token"));
			advance(now, 4);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.INTERVAL_NOT_ELAPSED, 1);
			TimeUnit.MILLISECONDS.sleep(1050);
			advance(now, 1);
			assertInstanceOf(DeviceTokenPollResult.Succeeded.class, grant.pollResult());
			assertEquals(2, server.getHitCount("/.well-known/oauth-authorization-server"));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void discoveryAttemptLimitRetainsTheGrantButAnActualTokenServerFailureFinishesIt() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var clock = TestClock.fromInstant(Instant.parse("2026-11-28T00:00:00Z"));
			var client = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId("terminal")
					.clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient()).clock(clock)
					.minimumTimeToLive(Duration.ofSeconds(30)).defaultTimeToLive(Duration.ofSeconds(30))
					.discoveryCooldown(Duration.ofSeconds(30)).discoveryMaximumStaleness(Duration.ZERO).build();
			var metadata = metadata(server);
			String document = "{\"issuer\":\"" + server.getBaseUri() + "\",\"token_endpoint\":\"" + server.uri("/token")
					+ "\",\"device_authorization_endpoint\":\"" + server.uri("/device") + "\"}";
			server.script("/.well-known/oauth-authorization-server", TestHttpsServer.Script.fromResponse(json(200, document)));
			client.warmUp();
			clock.advance(Duration.ofMinutes(1));
			client.warmUp();
			clock.advance(Duration.ofMinutes(1));
			var now = new AtomicLong();
			var grant = timed(client, metadata, now);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.DISCOVERY_ATTEMPT_LIMIT, 5);
			assertEquals(2, server.getHitCount("/.well-known/oauth-authorization-server"));
			assertEquals(0, server.getHitCount("/token"));

			server.script("/token", TestHttpsServer.Script.fromResponse(json(503, "{}")));
			var other = timed(server, now);
			advance(now, 5);
			assertEquals(503, assertThrows(OAuthErrorResponseException.class, other::pollResult).getStatus());
			assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, other.pollResult()).getReason());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void httpDateRetryDelayStartsWhenTheResponseArrives() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var clock = TestClock.fromInstant(Instant.parse("2026-11-28T00:00:00Z"));
			var metadata = metadata(server);
			var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("terminal")
					.clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient())
					.clock(clock).build();
			var now = new AtomicLong();
			var grant = timed(client, metadata, now);
			server.script("/token", exchange -> {
				clock.advance(Duration.ofSeconds(4));
				exchange.send(TestHttpsServer.Response.withStatus(400).header("Content-Type", "application/json")
						.header("Retry-After", "Sat, 28 Nov 2026 00:00:09 GMT").body("{\"error\":\"authorization_pending\"}").build());
			});
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 5);
			server.script("/token", TestHttpsServer.Script.fromResponse(json(200, TOKENS)));
			advance(now, 5);
			assertInstanceOf(DeviceTokenPollResult.Succeeded.class, grant.pollResult());
		}
	}

	@Test void startSuppressesInstructionsWhenTheFirstPollWouldReachOrExceedExpiry() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = client(metadata(server));
			for (int interval : List.of(2, 3)) {
				String instructions = INSTRUCTIONS.replace("\"expires_in\":600", "\"expires_in\":2")
						.replace("\"interval\":1", "\"interval\":" + interval);
				server.script("/device", TestHttpsServer.Script.fromResponse(json(200, instructions)));
				assertInstanceOf(DeviceAuthorizationResult.Expired.class,
						client.beginDeviceAuthorizationResult(TokenRequestOptions.builder().build()));
			}
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void expiredStartResponseSuppressesUserInstructions() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/device", exchange -> {
				TimeUnit.MILLISECONDS.sleep(1050);
				exchange.send(json(200, INSTRUCTIONS.replace("\"expires_in\":600", "\"expires_in\":2")));
			});
			var result = client(metadata(server)).beginDeviceAuthorizationResult(TokenRequestOptions.builder().build());
			assertInstanceOf(DeviceAuthorizationResult.Expired.class, result);
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void transportTimeoutBacksOffAndServerExpiryClosesTheHandle() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var metadata = metadata(server);
			var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("terminal")
					.clientAuthentication(ClientAuthentication.noneInstance()).requestTimeout(Duration.ofSeconds(1))
					.httpClient(TestTls.httpClient()).build();
			AtomicLong now = new AtomicLong();
			var grant = timed(client, metadata, now);
			server.script("/token", TestHttpsServer.Script.fromTarpit());
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.NETWORK_FAILURE, 10);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.INTERVAL_NOT_ELAPSED, 10);
			assertEquals(1, server.getHitCount("/token"));
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					error("slow_down"), error("authorization_pending"), error("expired_token"))));
			advance(now, 10);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.SLOW_DOWN, 10);
			advance(now, 10);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 10);
			advance(now, 10);
			assertEquals(DeviceTokenPollResult.Reason.EXPIRED, assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
			assertEquals(DeviceTokenPollResult.Reason.EXPIRED, assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
			assertEquals(4, server.getHitCount("/token"));
		}
	}

	@Test void deviceGrantRejectsChangedEndpointsBeforePolling() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var original = metadata(server);
			for (String changed : List.of("device", "token")) {
				var current = AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
						.deviceAuthorizationEndpoint(server.uri(changed.equals("device") ? "/new-device" : "/device"))
						.tokenEndpoint(server.uri(changed.equals("token") ? "/new-token" : "/token")).build();
				AtomicLong now = new AtomicLong();
				var grant = timed(client(current), original, now);
				advance(now, 5);
				assertEquals(OAuthException.Reason.METADATA_ENDPOINT_DRIFT,
						assertThrows(OAuthValidationException.class, grant::pollResult).getReason());
				assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
			}
			assertEquals(0, server.getHitCount("/token"));
			assertEquals(0, server.getHitCount("/new-token"));
		}
	}

	@Test void metadataAndInstructionsCheckDeviceInputBounds() throws Exception {
		String issuer = "https://issuer.example";
		for (String invalid : List.of("/relative", "http://issuer.example/device", issuer + "/device#part",
				"https://info@issuer.example/device", issuer + "/" + "a".repeat(8_192))) {
			String document = "{\"issuer\":\"" + issuer + "\",\"token_endpoint\":\"" + issuer + "/token\","
					+ "\"device_authorization_endpoint\":\"" + invalid + "\"}";
			assertInstanceOf(AuthorizationServerMetadataParseResult.Rejected.class, AuthorizationServerMetadata.fromJsonResult(issuer, document));
		}
		try (var server = TestHttpsServer.start()) {
			var client = client(metadata(server));
			var options = TokenRequestOptions.builder().build();
			for (String invalid : List.of(INSTRUCTIONS.replace("AB-C9", "u".repeat(257)),
					INSTRUCTIONS.replace("device-credential", "d".repeat(16_385)),
					INSTRUCTIONS.replace("verify.example/enter", "verify.example/" + "a".repeat(8_192)),
					INSTRUCTIONS.replace("AB-C9", "A\\nB"),
					// Not an object, or a successful status carrying an error member.
					"[]", INSTRUCTIONS.replace("{", "{\"error\":\"authorization_pending\","),
					// An empty user code, or one with DEL, which is outside printable US-ASCII.
					INSTRUCTIONS.replace("\"user_code\":\"AB-C9\"", "\"user_code\":\"\""),
					INSTRUCTIONS.replace("\"user_code\":\"AB-C9\"", "\"user_code\":\"AB\\u007fC9\""),
					// A lifetime written as a string, or an interval below one second.
					INSTRUCTIONS.replace("\"expires_in\":600", "\"expires_in\":\"600\""),
					INSTRUCTIONS.replace("\"interval\":1", "\"interval\":0"),
					// A fragment does not exempt the rest of the complete URI from the https check.
					INSTRUCTIONS.replace("https://verify.example/enter?code=AB-C9", "http://verify.example/enter?code=AB-C9#entry"))) {
				server.script("/device", TestHttpsServer.Script.fromResponse(json(200, invalid)));
				assertEquals(OAuthException.Reason.ENDPOINT_RESPONSE_MALFORMED,
						assertThrows(OAuthResponseException.class, () -> client.beginDeviceAuthorizationResult(options)).getReason());
			}
			// A fragment in the complete URI is kept for the application's display.
			server.script("/device", TestHttpsServer.Script.fromResponse(json(200,
					INSTRUCTIONS.replace("enter?code=AB-C9", "enter?code=AB-C9#entry"))));
			var display = assertInstanceOf(DeviceAuthorizationResult.Started.class, client.beginDeviceAuthorizationResult(options)).getAuthorization();
			assertEquals(URI.create("https://verify.example/enter?code=AB-C9#entry"), display.getVerificationUriComplete().orElseThrow());
			assertEquals(URI.create("https://verify.example/enter"), display.getVerificationUri());
			display.cancel();
			String longLived = INSTRUCTIONS.replace("600", "2147483647");
			for (long interval : List.of(Duration.ofDays(1).toSeconds(), (long) Integer.MAX_VALUE)) {
				server.script("/device", TestHttpsServer.Script.fromResponse(json(200,
						longLived.replace("\"interval\":1", "\"interval\":" + interval))));
				assertInstanceOf(DeviceAuthorizationResult.Expired.class, client.beginDeviceAuthorizationResult(options));
			}
			server.script("/device", TestHttpsServer.Script.fromResponse(json(200,
					longLived.replace("\"interval\":1", "\"interval\":84600"))));
			var grant = assertInstanceOf(DeviceAuthorizationResult.Started.class, client.beginDeviceAuthorizationResult(options)).getAuthorization();
			Duration wait = assertInstanceOf(DeviceTokenPollResult.Retryable.class, grant.pollResult()).getRetryAfter();
			assertTrue(wait.compareTo(Duration.ofMinutes(1410)) <= 0 && wait.compareTo(Duration.ofHours(23)) > 0);
		}
	}

	@Test void googleRequiresEffectiveScopesBeforeDiscovery() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var builder = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId("fixture-client")
					.clientAuthentication(ClientAuthentication.fromClientSecretPost("fixture-secret"))
					.googleDeviceAuthorizationCompatibility(true).httpClient(TestTls.httpClient());
			var defaults = TokenRequestOptions.builder().build();
			assertThrows(IllegalArgumentException.class, () -> builder.build().beginDeviceAuthorizationResult(defaults));
			var client = builder.scopes(Set.of("read")).build();
			assertThrows(IllegalArgumentException.class, () -> client.beginDeviceAuthorizationResult(
					TokenRequestOptions.builder().scopes(Set.of()).build()));
			assertTrue(server.getRequests().isEmpty());

			String document = "{\"issuer\":\"" + server.getBaseUri() + "\",\"token_endpoint\":\"" + server.uri("/token")
					+ "\",\"device_authorization_endpoint\":\"" + server.uri("/device") + "\"}";
			server.script("/.well-known/oauth-authorization-server", TestHttpsServer.Script.fromResponse(json(200, document)));
			server.script("/device", TestHttpsServer.Script.fromResponse(json(200, INSTRUCTIONS)));
			assertInstanceOf(DeviceAuthorizationResult.Started.class, client.beginDeviceAuthorizationResult(defaults));
			assertEquals(List.of("read"), QueryParameters.parse(server.getRequests("/device").get(0).getBodyAsString()).getValues("scope"));
		}
	}

	@Test void googleCompatibilityUsesDocumentedStartAndPollForms() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var metadata = metadata(server);
			var options = TokenRequestOptions.builder().scopes(Set.of("read")).build();
			String instructions = INSTRUCTIONS.replace("\"verification_uri\":", "\"verification_url\":");
			server.script("/device", TestHttpsServer.Script.fromResponse(json(200, instructions)));
			var enabled = new AtomicLong();
			var builder = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("fixture-client")
					.observer(new OAuthObserver() {
						@Override public void didEnableGoogleDeviceAuthorizationCompatibility() { enabled.incrementAndGet(); }
					})
					.clientAuthentication(ClientAuthentication.fromClientSecretPost("fixture-secret")).httpClient(TestTls.httpClient());
			assertThrows(OAuthResponseException.class, () -> builder.build().beginDeviceAuthorizationResult(options));
			assertEquals(0, enabled.get());
			var client = builder.googleDeviceAuthorizationCompatibility(true).build();
			assertEquals(1, enabled.get());
			var grant = assertInstanceOf(DeviceAuthorizationResult.Started.class, client.beginDeviceAuthorizationResult(options)).getAuthorization();
			assertEquals(URI.create("https://verify.example/enter"), grant.getVerificationUri());
			var request = server.getRequests("/device").get(1);
			var form = QueryParameters.parse(request.getBodyAsString());
			assertEquals(List.of("fixture-client"), form.getValues("client_id"));
			assertEquals(List.of("read"), form.getValues("scope"));
			assertTrue(form.getValues("client_secret").isEmpty());
			assertTrue(request.getHeader("Authorization").isEmpty());
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					json(428, "{\"error\":\"authorization_pending\"}"), json(200, TOKENS))));
			DeviceTokenPollResult result = grant.pollResult();
			while (result instanceof DeviceTokenPollResult.Retryable retry) {
				TimeUnit.NANOSECONDS.sleep(retry.getRetryAfter().toNanos());
				result = grant.pollResult();
			}
			assertInstanceOf(DeviceTokenPollResult.Succeeded.class, result);
			assertEquals(2, server.getHitCount("/token"));
			var token = QueryParameters.parse(server.getRequests("/token").get(0).getBodyAsString());
			assertEquals(List.of("fixture-client"), token.getValues("client_id"));
			assertEquals(List.of("fixture-secret"), token.getValues("client_secret"));
			assertEquals(List.of("device-credential"), token.getValues("device_code"));
			assertThrows(OAuthResponseException.class, () -> builder.googleDeviceAuthorizationCompatibility(null).build()
					.beginDeviceAuthorizationResult(options));
			String ambiguous = instructions.replace("\"verification_url\":", "\"verification_uri\":\"https://other.example/\",\"verification_url\":");
			server.script("/device", TestHttpsServer.Script.fromResponse(json(200, ambiguous)));
			assertThrows(OAuthResponseException.class, () -> client.beginDeviceAuthorizationResult(options));
			// Both names may appear when they carry the same URI.
			String agreeing = instructions.replace("\"verification_url\":", "\"verification_uri\":\"https://verify.example/enter\",\"verification_url\":");
			server.script("/device", TestHttpsServer.Script.fromResponse(json(200, agreeing)));
			var agreed = assertInstanceOf(DeviceAuthorizationResult.Started.class, client.beginDeviceAuthorizationResult(options)).getAuthorization();
			assertEquals(URI.create("https://verify.example/enter"), agreed.getVerificationUri());
			agreed.cancel();
			assertEquals(1, enabled.get());
			server.script("/device", TestHttpsServer.Script.fromResponse(json(403, "{\"error_code\":\"rate_limit_exceeded\"}")));
			var quota = assertThrows(OAuthErrorResponseException.class, () -> client.beginDeviceAuthorizationResult(options));
			assertTrue(quota.isTemporaryCondition());
			assertEquals(403, quota.getStatus());
			assertEquals("rate_limit_exceeded", quota.getErrorCode().orElseThrow());
			assertThrows(IllegalStateException.class, () -> builder.googleDeviceAuthorizationCompatibility(true)
					.clientAuthentication(ClientAuthentication.noneInstance()).build());
		}
	}

	@Test void deviceGrantAcceptsAuth0TokenErrorStatuses() throws Exception {
		try (var server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					json(403, "{\"error\":\"authorization_pending\"}"),
					json(429, "{\"error\":\"slow_down\"}"),
					json(403, "{\"error\":\"authorization_pending\"}"),
					json(403, "{\"error\":\"expired_token\"}"),
					json(503, "{\"error\":\"authorization_pending\"}"))));
			var now = new AtomicLong();
			var grant = timed(server, now);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 5);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.SLOW_DOWN, 10);
			advance(now, 10);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 10);
			advance(now, 10);
			assertEquals(DeviceTokenPollResult.Reason.EXPIRED, assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());

			var other = timed(server, now);
			advance(now, 5);
			assertEquals(503, assertThrows(OAuthErrorResponseException.class, other::pollResult).getStatus());
			assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, other.pollResult()).getReason());
		}
	}

	// GitHub answers every poll with HTTP 200, and a GitHub App's token has an empty scope.
	@Test void gitHubPollingOnHttp200ReachesTheToken() throws Exception {
		try (var server = TestHttpsServer.start()) {
			String details = ",\"error_description\":\"The authorization request is still pending.\","
					+ "\"error_uri\":\"https://docs.example/errors\"";
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					json(200, "{\"error\":\"authorization_pending\"" + details + "}"),
					json(200, "{\"error\":\"slow_down\"" + details + ",\"interval\":10}"),
					json(200, "{\"error\":\"authorization_pending\"" + details + "}"),
					json(200, "{\"access_token\":\"TEST-ONLY\",\"token_type\":\"bearer\",\"scope\":\"\"}"))));
			var now = new AtomicLong();
			var grant = timed(server, now);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 5);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.SLOW_DOWN, 10);
			advance(now, 10);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 10);
			advance(now, 10);
			var tokens = assertInstanceOf(DeviceTokenPollResult.Succeeded.class, grant.pollResult()).getTokens();
			assertEquals("", tokens.getScope().orElseThrow());
			assertEquals(Set.of(), tokens.getGrantedScopes().orElseThrow());
			assertEquals(4, server.getHitCount("/token"));
		}
	}

	@Test void deviceErrorsDecideThePollOnHttp200AndEvery4xx() throws Exception {
		try (var server = TestHttpsServer.start()) {
			for (int status : List.of(200, 400, 401, 403, 404, 422, 428, 429, 499)) {
				// An access token beside the error is never released. On HTTP 200 it makes the answer malformed (below).
				String tokens = status == 200 ? "}" : ",\"access_token\":\"TEST-ONLY\",\"token_type\":\"Bearer\"}";
				server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
						json(status, "{\"error\":\"authorization_pending\"" + tokens),
						json(status, "{\"error\":\"slow_down\"" + tokens),
						json(status, "{\"error\":\"access_denied\"" + tokens),
						json(status, "{\"error\":\"authorization_declined\"" + tokens),
						json(status, "{\"error\":\"expired_token\"" + tokens))));
				var now = new AtomicLong();
				var grant = timed(server, now);
				advance(now, 5);
				assertRetry(grant, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 5);
				advance(now, 5);
				assertRetry(grant, DeviceTokenPollResult.RetryReason.SLOW_DOWN, 10);
				advance(now, 10);
				assertEquals(OAuthEndpointError.ACCESS_DENIED, assertInstanceOf(DeviceTokenPollResult.Rejected.class,
						grant.pollResult(), "status " + status).getError());
				assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
				var declined = timed(server, now);
				advance(now, 5);
				assertEquals(OAuthEndpointError.ACCESS_DENIED, assertInstanceOf(DeviceTokenPollResult.Rejected.class,
						declined.pollResult(), "status " + status).getError());
				var expired = timed(server, now);
				advance(now, 5);
				assertEquals(DeviceTokenPollResult.Reason.EXPIRED, assertInstanceOf(DeviceTokenPollResult.Closed.class,
						expired.pollResult(), "status " + status).getReason());
				assertEquals(DeviceTokenPollResult.Reason.EXPIRED, assertInstanceOf(DeviceTokenPollResult.Closed.class, expired.pollResult()).getReason());
			}
		}
	}

	@Test void anyOtherErrorOnHttp200RejectsTheGrant() throws Exception {
		try (var server = TestHttpsServer.start()) {
			for (var example : Map.of("invalid_grant", OAuthEndpointError.INVALID_GRANT, "AUTHORIZATION_PENDING", OAuthEndpointError.UNRECOGNIZED,
					"incorrect_device_code", OAuthEndpointError.UNRECOGNIZED).entrySet()) {
				server.script("/token", TestHttpsServer.Script.fromResponse(json(200, "{\"error\":\"" + example.getKey() + "\"}")));
				var now = new AtomicLong();
				var grant = timed(server, now);
				advance(now, 5);
				assertEquals(example.getValue(), assertInstanceOf(DeviceTokenPollResult.Rejected.class, grant.pollResult()).getError());
				assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
			}
			assertEquals(3, server.getHitCount("/token"));
		}
	}

	@Test void serverErrorsAndMalformedErrorsStillFinishTheGrantWithAnException() throws Exception {
		try (var server = TestHttpsServer.start()) {
			List<TestHttpsServer.Response> responses = new java.util.ArrayList<>();
			for (String code : List.of("authorization_pending", "slow_down", "access_denied", "authorization_declined", "expired_token"))
				for (int status : List.of(500, 502, 503)) responses.add(json(status, "{\"error\":\"" + code + "\"}"));
			responses.add(json(200, "{\"error\":\"temporarily_unavailable\"}"));
			int endpointErrors = responses.size();
			// HTTP 200 with an error that names nothing, or with credentials beside an error, a pending one included.
			for (String error : List.of("\"\"", "null", "1")) responses.add(json(200, "{\"error\":" + error + "}"));
			for (String error : List.of("\"authorization_pending\"", "\"access_denied\"", "\"invalid_grant\"", "\"\"", "null"))
				responses.add(json(200, "{\"error\":" + error + "," + TOKENS.substring(1)));
			for (int index = 0; index < responses.size(); index++) {
				var response = responses.get(index);
				server.script("/token", TestHttpsServer.Script.fromResponse(response));
				var now = new AtomicLong();
				var grant = timed(server, now);
				advance(now, 5);
				if (index < endpointErrors) assertThrows(OAuthErrorResponseException.class, grant::pollResult);
				else assertEquals(OAuthException.Reason.DOCUMENT_MALFORMED, assertThrows(OAuthResponseException.class, grant::pollResult).getReason());
				assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
			}
			// No error member and no credentials.
			server.script("/token", TestHttpsServer.Script.fromResponse(json(200, "{\"interval\":5}")));
			var now = new AtomicLong();
			var grant = timed(server, now);
			advance(now, 5);
			assertEquals(OAuthException.Reason.DOCUMENT_MALFORMED, assertThrows(OAuthResponseException.class, grant::pollResult).getReason());
			assertEquals(DeviceTokenPollResult.Reason.FINISHED, assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
			assertEquals(responses.size() + 1, server.getHitCount("/token"));
		}
	}

	@Test void expiringDeviceDiscoveryLetsClientCredentialsFinishWithinItsOwnDeadline() throws Exception {
		try (var server = TestHttpsServer.start()) {
			String path = "/.well-known/oauth-authorization-server";
			var client = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId("terminal")
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic("fixture"))
					.httpClient(TestTls.httpClient()).build();
			var source = ClientCredentialsTokenSource.withClient(client).scopes(Set.of("read")).build();
			String doc = "{\"issuer\":\"" + server.getBaseUri() + "\",\"token_endpoint\":\"" + server.uri("/token")
					+ "\",\"device_authorization_endpoint\":\"" + server.uri("/device") + "\"}";
			var metadataResponse = json(200, doc);
			var held = TestHttpsServer.HeldScript.fromResponse(metadataResponse);
			server.script(path, held);
			server.script("/token", TestHttpsServer.Script.fromResponse(json(200, TOKENS)));
			var now = new AtomicLong();
			var device = timed(client, metadata(server), now);
			advance(now, 117);
			var poll = new FutureTask<>(device::pollResult);
			var credentials = new FutureTask<>(source::getAccessTokenResult);
			var leader = new Thread(poll);
			var follower = new Thread(credentials);
			try {
				leader.start();
				assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(2)));
				server.script(path, TestHttpsServer.Script.fromResponse(metadataResponse));
				follower.start();
				assertTimeoutPreemptively(Duration.ofSeconds(2), () -> {
					while (java.util.Arrays.stream(follower.getStackTrace()).noneMatch(frame ->
							frame.getClassName().equals(AuthorizationServerCache.class.getName())
									&& frame.getMethodName().equals("await"))) TimeUnit.MILLISECONDS.sleep(1);
				});
				assertInstanceOf(DeviceTokenPollResult.Retryable.class, poll.get(5, TimeUnit.SECONDS));
				var token = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, credentials.get(5, TimeUnit.SECONDS)).getAccessToken();
				assertSame(token, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
				assertEquals(2, server.getHitCount(path));
				assertEquals(1, server.getHitCount("/token"));
				assertEquals(List.of("client_credentials"), QueryParameters.parse(server.getRequests("/token").get(0).getBodyAsString()).getValues("grant_type"));
			} finally {
				held.release();
				leader.interrupt(); follower.interrupt();
				leader.join(5000); follower.join(5000);
			}
		}
	}

	@Test void discoveryTransportTimeoutKeepsTheTokenPollingInterval() throws Exception {
		try (var server = TestHttpsServer.start()) {
			String path = "/.well-known/oauth-authorization-server";
			server.script(path, TestHttpsServer.Script.fromTarpit());
			var client = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId("terminal")
					.clientAuthentication(ClientAuthentication.noneInstance()).requestTimeout(Duration.ofSeconds(1))
					.httpClient(TestTls.httpClient()).build();
			var now = new AtomicLong();
			var grant = timed(client, metadata(server), now);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.NETWORK_FAILURE, 5);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.NETWORK_FAILURE, 5);
			assertEquals(1, server.getHitCount(path));
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void googlePollingFollowsTheGeneralRulesAndHonorsRetryAfterOnce() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var metadata = metadata(server);
			var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("fixture-client")
					.clientAuthentication(ClientAuthentication.fromClientSecretPost("fixture")).googleDeviceAuthorizationCompatibility(true)
					.httpClient(TestTls.httpClient()).build();
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					TestHttpsServer.Response.withStatus(403).header("Content-Type", "application/json").header("Retry-After", "30")
							.body("{\"error\":\"slow_down\"}").build(),
					json(429, "{\"error\":\"slow_down\"}"), json(403, "{\"error\":\"access_denied\"}"),
					json(428, "{\"error\":\"authorization_pending\"}"))));
			AtomicLong now = new AtomicLong();
			var grant = timed(client, metadata, now);
			advance(now, 5);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.SLOW_DOWN, 30);
			advance(now, 10);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.INTERVAL_NOT_ELAPSED, 20);
			assertEquals(1, server.getHitCount("/token"));
			advance(now, 20);
			assertRetry(grant, DeviceTokenPollResult.RetryReason.SLOW_DOWN, 15);
			advance(now, 15);
			assertEquals(OAuthEndpointError.ACCESS_DENIED, assertInstanceOf(DeviceTokenPollResult.Rejected.class, grant.pollResult()).getError());
			var standard = timed(server, now);
			advance(now, 5);
			assertRetry(standard, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING, 5);
		}
	}

	@Test void cancellationOrExpiryDuringPreparationSuppressesTransportSubmission() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var metadata = metadata(server);
			for (var reason : List.of(DeviceTokenPollResult.Reason.CANCELLED, DeviceTokenPollResult.Reason.EXPIRED)) {
				AtomicReference<DeviceAuthorization> reference = new AtomicReference<>();
				AtomicLong now = new AtomicLong();
				var client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("terminal")
						.clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient()).observer(new OAuthObserver() {
							@Override public void willRequestEndpoint(@NonNull OAuthEndpoint kind, @NonNull URI uri) {
								if (kind == OAuthEndpoint.TOKEN) {
									if (reason == DeviceTokenPollResult.Reason.CANCELLED) java.util.Objects.requireNonNull(reference.get()).cancel();
									else advance(now, 120);
								}
							}
						}).build();
				var grant = timed(client, metadata, now);
				reference.set(grant);
				advance(now, 5);
				assertEquals(reason, assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult()).getReason());
			}
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void cancellationDuringAPollSuppressesReleaseAndConcurrentPollsSendNothing() throws Exception {
		try (var server = TestHttpsServer.start()) {
			CountDownLatch release = new CountDownLatch(1);
			server.script("/token", exchange -> {
				if (!release.await(5, TimeUnit.SECONDS)) throw new AssertionError("test did not release response");
				exchange.send(json(200, TOKENS));
			});
			AtomicLong now = new AtomicLong();
			var grant = timed(server, now);
			advance(now, 5);
			var executor = Executors.newSingleThreadExecutor();
			try {
				var first = executor.submit(grant::pollResult);
				assertTrue(server.awaitRequestCount(1, Duration.ofSeconds(5)));
				assertRetry(grant, DeviceTokenPollResult.RetryReason.POLL_IN_PROGRESS, 5);
				grant.cancel();
				release.countDown();
				assertEquals(DeviceTokenPollResult.Reason.CANCELLED,
						assertInstanceOf(DeviceTokenPollResult.Closed.class, first.get(5, TimeUnit.SECONDS)).getReason());
				assertEquals(1, server.getHitCount("/token"));
			} finally {
				release.countDown();
				executor.shutdownNow();
			}
		}
	}

	private static void assertRetry(@NonNull DeviceAuthorization grant, DeviceTokenPollResult.@NonNull RetryReason reason,
			long seconds) {
		var retry = assertInstanceOf(DeviceTokenPollResult.Retryable.class, grant.pollResult());
		assertEquals(reason, retry.getReason());
		assertEquals(Duration.ofSeconds(seconds), retry.getRetryAfter());
	}

	private static @NonNull AuthorizationServerMetadata metadata(@NonNull TestHttpsServer server) {
		return AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
				.deviceAuthorizationEndpoint(server.uri("/device")).tokenEndpoint(server.uri("/token")).build();
	}
	private static @NonNull OAuthClient client(@NonNull AuthorizationServerMetadata metadata) {
		return OAuthClient.withAuthorizationServerMetadata(metadata).clientId("terminal")
				.clientAuthentication(ClientAuthentication.fromClientSecretBasic("fixture")).httpClient(TestTls.httpClient()).build();
	}
	private static @NonNull DeviceAuthorization timed(@NonNull TestHttpsServer server, @NonNull AtomicLong now) {
		var metadata = metadata(server);
		return timed(client(metadata), metadata, now);
	}
	private static @NonNull DeviceAuthorization timed(@NonNull OAuthClient client, @NonNull AuthorizationServerMetadata metadata,
			@NonNull AtomicLong now) {
		return new DeviceAuthorization(client, metadata, Set.of("read"), "secret", "code", URI.create("https://verify.example"),
				null, Duration.ofMinutes(2), Duration.ofSeconds(5), now.get(), now::get);
	}
	private static void advance(@NonNull AtomicLong now, int seconds) { now.addAndGet(Duration.ofSeconds(seconds).toNanos()); }
	private static TestHttpsServer.@NonNull Response error(@NonNull String code) { return json(400, "{\"error\":\"" + code + "\"}"); }
	private static TestHttpsServer.@NonNull Response json(int status, @NonNull String text) {
		return TestHttpsServer.Response.withStatus(status).header("Content-Type", "application/json").body(text).build();
	}
}
