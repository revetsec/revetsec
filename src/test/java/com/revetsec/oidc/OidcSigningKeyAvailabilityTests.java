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
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.jose.JwksUnavailableException;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.RemoteJwksSource;
import com.revetsec.oauth.AuthorizationRedirect;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.DeviceTokenPollResult;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.oauth.RefreshToken;
import com.revetsec.testing.JsonText;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestHttpsServer.Response;
import com.revetsec.testing.TestHttpsServer.Script;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJwk.Fixture;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestSealers;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An OIDC client loads the provider's signing keys before it sends a one-time credential, and {@code warmUp()} reports
 * a key set that cannot verify anything the client accepts.
 */
final class OidcSigningKeyAvailabilityTests {
	private static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	private static final URI CALLBACK = URI.create("https://rp.example/callback");
	private static final String SECRET = "TEST-ONLY-client-secret-of-32-bytes!";
	private static final Response NO_KEYS = Response.fromStatus(503);

	@Test void aRefreshTokenIsNotSentWhileNoKeySetCanBeLoaded() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestClock clock = TestClock.fromInstant(NOW);
			server.script("/jwks", Script.fromSequence(List.of(NO_KEYS, keySet())));
			OidcClient client = builder(server, clock).build();
			OidcSessionReference session = session(server);
			respondWithTokens(server, idToken(server, null));

			JwksUnavailableException failure = assertThrows(JwksUnavailableException.class,
					() -> client.refreshResult(RefreshToken.fromValue("old-refresh"), session));
			assertTrue(failure.isTemporaryCondition());
			assertEquals(0, server.getHitCount("/token"));

			clock.advance(Duration.ofSeconds(30));
			assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(RefreshToken.fromValue("old-refresh"), session));
			assertEquals(List.of("old-refresh"), form(server).getValues("refresh_token"));
			assertEquals(1, server.getHitCount("/token"));
			assertEquals(2, server.getHitCount("/jwks"));
		}
	}

	@Test void anAuthorizationCodeIsNotSentWhileNoKeySetCanBeLoaded() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/jwks", Script.fromResponse(NO_KEYS));
			OidcClient client = builder(server, TestClock.fromInstant(NOW)).build();
			AuthorizationRedirect redirect = client.beginAuthentication();
			respondWithTokens(server, idToken(server, parameter(redirect, "nonce")));
			assertThrows(JwksUnavailableException.class, () -> complete(client, redirect));
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void aKeySetWithoutAKeyOfItsOwnDoesNotHoldTheCodeBack() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			// The provider can publish the key it signs with after this load, so verification asks again.
			server.script("/jwks", Script.fromSequence(List.of(Response.fromJwks("{\"keys\":[]}"), keySet())));
			OidcClient client = builder(server, TestClock.fromInstant(NOW)).build();
			AuthorizationRedirect redirect = client.beginAuthentication();
			respondWithTokens(server, idToken(server, parameter(redirect, "nonce")));
			assertInstanceOf(OidcAuthenticationResult.Succeeded.class, complete(client, redirect));
			assertEquals(2, server.getHitCount("/jwks"));
		}
	}

	@Test void aCachedKeySetNeedsNoRequestBeforeTheTokenRequest() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestClock clock = TestClock.fromInstant(NOW);
			server.script("/jwks", Script.fromSequence(List.of(keySet(), NO_KEYS)));
			OidcClient client = builder(server, clock).build();
			OidcSessionReference session = session(server);
			respondWithTokens(server, idToken(server, null));
			client.warmUp();
			assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(RefreshToken.fromValue("old-refresh"), session));
			assertEquals(List.of("/jwks", "/token"), paths(server));

			// Expired but within the allowed staleness: the token is sent first, and only verification asks for keys.
			clock.advance(Duration.ofMinutes(20));
			assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(RefreshToken.fromValue("old-refresh"), session));
			assertEquals(List.of("/jwks", "/token", "/token", "/jwks"), paths(server));
		}
	}

	@Test void aKeySetPastItsAllowedStalenessIsLoadedAgainBeforeTheTokenRequest() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestClock clock = TestClock.fromInstant(NOW);
			server.script("/jwks", Script.fromSequence(List.of(keySet(), NO_KEYS)));
			RemoteJwksSource keys = RemoteJwksSource.withUri(server.uri("/jwks")).clock(clock).httpClient(TestTls.httpClient())
					.maximumStaleness(Duration.ZERO).build();
			OidcClient client = builder(server, clock).jwksSource(keys).build();
			OidcSessionReference session = session(server);
			client.warmUp();
			clock.advance(Duration.ofMinutes(20));
			assertThrows(JwksUnavailableException.class, () -> client.refreshResult(RefreshToken.fromValue("old-refresh"), session));
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test void aClientThatOnlyAcceptsHmacIdTokensNeverLoadsKeys() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server, TestClock.fromInstant(NOW))
					.compatibility(Set.of(OidcCompatibilityMode.HMAC_ID_TOKENS))
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic(SECRET))
					.idTokenSigningAlgorithms(Set.of(JwsAlgorithm.HS256)).build();
			server.script("/token", Script.fromResponse(Response.fromJson(200,
					"{\"access_token\":\"new-access\",\"token_type\":\"Bearer\"}")));
			client.warmUp();
			assertInstanceOf(OidcRefreshResult.Succeeded.class, client.refreshResult(RefreshToken.fromValue("old-refresh"), session(server)));
			assertEquals(List.of("/token"), paths(server));
		}
	}

	@Test void aDevicePollWaitsForTheKeySetWithoutSpendingTheDeviceCode() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestClock clock = TestClock.fromInstant(NOW);
			server.script("/jwks", Script.fromSequence(List.of(NO_KEYS, keySet())));
			OidcClient client = deviceClient(server, clock);
			OidcDeviceAuthentication grant = beginDevice(server, client);
			respondWithTokens(server, idToken(server, null));

			OidcDevicePollResult.Retryable retry = assertInstanceOf(OidcDevicePollResult.Retryable.class, pollWhenDue(grant));
			assertEquals(DeviceTokenPollResult.RetryReason.SIGNING_KEYS_UNAVAILABLE, retry.getReason());
			assertEquals(0, server.getHitCount("/token"));

			clock.advance(Duration.ofSeconds(30));
			assertInstanceOf(OidcDevicePollResult.Succeeded.class, pollWhenDue(grant));
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void aDevicePollSucceedsWhenDiscoveryAndKeysBothHang() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String discovery = "/.well-known/openid-configuration";
			server.script(discovery, Script.fromResponse(Response.fromJson(200, JsonText.object(List.of(
					Map.entry("issuer", JsonText.string(server.getBaseUri().toString())),
					Map.entry("authorization_endpoint", JsonText.string(server.uri("/authorize").toString())),
					Map.entry("token_endpoint", JsonText.string(server.uri("/token").toString())),
					Map.entry("device_authorization_endpoint", JsonText.string(server.uri("/device").toString())),
					Map.entry("jwks_uri", JsonText.string(server.uri("/jwks").toString())),
					Map.entry("response_types_supported", JsonText.stringArray(List.of("code"))),
					Map.entry("subject_types_supported", JsonText.stringArray(List.of("public"))),
					Map.entry("id_token_signing_alg_values_supported", JsonText.stringArray(List.of("RS256"))))))));
			server.script("/jwks", Script.fromResponse(keySet()));
			TestClock clock = TestClock.fromInstant(NOW.minus(Duration.ofMinutes(11)));
			OidcClient client = OidcClient.withIssuer(server.getBaseUri().toString()).clientId("client").redirectUri(CALLBACK).clock(clock)
					.httpClient(TestTls.httpClient()).clientAuthentication(ClientAuthentication.noneInstance()).enableDeviceAuthentication(true)
					.requestTimeout(Duration.ofSeconds(2)).totalDeadline(Duration.ofSeconds(3)).build();
			client.warmUp();
			OidcDeviceAuthentication grant = beginDevice(server, client);
			respondWithTokens(server, idToken(server, null));
			clock.advance(Duration.ofMinutes(11));
			server.script(discovery, Script.fromTarpit());
			server.script("/jwks", Script.fromTarpit());

			assertInstanceOf(OidcDevicePollResult.Succeeded.class, pollWhenDue(grant));
			assertEquals(1, server.getHitCount("/token"));
			assertEquals(2, server.getHitCount("/jwks"));
		}
	}

	@Test void anInterruptedKeyLoadLeavesTheDeviceGrantOpen() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestHttpsServer.HeldScript held = TestHttpsServer.HeldScript.fromResponse(keySet());
			server.script("/jwks", held);
			OidcDeviceAuthentication grant = beginDevice(server, deviceClient(server, TestClock.fromInstant(NOW)));
			respondWithTokens(server, idToken(server, null));
			FutureTask<JwksUnavailableException> task = new FutureTask<>(
					() -> assertThrows(JwksUnavailableException.class, () -> pollWhenDue(grant)));
			Thread poller = new Thread(task, "interrupted-device-poll");
			poller.setDaemon(true);
			poller.start();
			assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(30)));
			poller.interrupt();
			assertEquals(JwksUnavailableException.Reason.INTERRUPTED, task.get(30, TimeUnit.SECONDS).getReason());
			held.release();
			server.script("/jwks", Script.fromResponse(keySet()));
			assertEquals(0, server.getHitCount("/token"));
			assertInstanceOf(OidcDevicePollResult.Succeeded.class, pollWhenDue(grant));
		}
	}

	@Test void aPermanentKeySetFailureEndsTheDeviceGrant() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/jwks", Script.fromResponse(Response.fromStatus(404)));
			OidcDeviceAuthentication grant = beginDevice(server, deviceClient(server, TestClock.fromInstant(NOW)));
			assertFalse(assertThrows(JwksUnavailableException.class, () -> pollWhenDue(grant)).isTemporaryCondition());
			assertEquals(0, server.getHitCount("/token"));
			assertInstanceOf(OidcDevicePollResult.Closed.class, grant.pollResult());
		}
	}

	@Test void warmUpFailsWhenNoKeyCanVerifyAnIdToken() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String ec = TestJwk.withFixture(Fixture.IDP_SIGNING_EC_P256).kid("ec").toKeySetJson();
			for (String unsuitable : List.of("{\"keys\":[]}", ec, rsa("PS256"))) {
				server.script("/jwks", Script.fromResponse(Response.fromJwks(unsuitable)));
				assertNoUsableKey(builder(server, TestClock.fromInstant(NOW)).idTokenSigningAlgorithms(Set.of(JwsAlgorithm.RS256)).build());
			}
			server.script("/jwks", Script.fromResponse(Response.fromJwks(ec)));
			builder(server, TestClock.fromInstant(NOW)).idTokenSigningAlgorithms(Set.of(JwsAlgorithm.RS256, JwsAlgorithm.ES256)).build().warmUp();
		}
	}

	@Test void warmUpChecksTheUserInfoAlgorithmSeparately() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/jwks", Script.fromResponse(Response.fromJwks(rsa("RS256"))));
			OidcClient.Builder signed = builder(server, TestClock.fromInstant(NOW)).idTokenSigningAlgorithms(Set.of(JwsAlgorithm.RS256));
			signed.userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).build().warmUp();
			assertNoUsableKey(signed.userInfoSignedResponseAlgorithm(JwsAlgorithm.PS256).build());

			// HMAC ID tokens need no public key, but signed UserInfo still does.
			signed = signed.compatibility(Set.of(OidcCompatibilityMode.HMAC_ID_TOKENS)).clientAuthentication(ClientAuthentication.fromClientSecretBasic(SECRET))
					.idTokenSigningAlgorithms(Set.of(JwsAlgorithm.HS256));
			assertNoUsableKey(signed.build());
			signed.userInfoSignedResponseAlgorithm(JwsAlgorithm.RS256).build().warmUp();
		}
	}

	@Test void aClientThatAcceptsHmacTooNeedsAKeySetButNoKeyInIt() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OidcClient client = builder(server, TestClock.fromInstant(NOW))
					.compatibility(Set.of(OidcCompatibilityMode.HMAC_ID_TOKENS))
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic(SECRET))
					.idTokenSigningAlgorithms(Set.of(JwsAlgorithm.HS256, JwsAlgorithm.RS256)).build();
			server.script("/jwks", Script.fromResponse(Response.fromJwks("{\"keys\":[]}")));
			client.warmUp();
			assertEquals(1, server.getHitCount("/jwks"));
		}
	}

	private static void assertNoUsableKey(@NonNull OidcClient client) {
		JwksUnavailableException failure = assertThrows(JwksUnavailableException.class, client::warmUp);
		assertEquals(JwksUnavailableException.Reason.NO_USABLE_KEY, failure.getReason());
		assertFalse(failure.isTemporaryCondition());
	}

	private static OidcClient.@NonNull Builder builder(@NonNull TestHttpsServer server, @NonNull TestClock clock) {
		return OidcClient.withProviderMetadata(OidcProviderMetadata.withIssuer(server.getBaseUri().toString())
						.authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token"))
						.deviceAuthorizationEndpoint(server.uri("/device")).userInfoEndpoint(server.uri("/userinfo"))
						.jwksUri(server.uri("/jwks")).idTokenSigningAlgValuesSupported(Set.of("RS256", "ES256", "HS256")).build())
				.clientId("client").redirectUri(CALLBACK).clock(clock).httpClient(TestTls.httpClient());
	}

	private static @NonNull OidcClient deviceClient(@NonNull TestHttpsServer server, @NonNull TestClock clock) {
		return builder(server, clock).enableDeviceAuthentication(true).clientAuthentication(ClientAuthentication.noneInstance()).build();
	}

	private static @NonNull OidcDeviceAuthentication beginDevice(@NonNull TestHttpsServer server, @NonNull OidcClient client) {
		server.script("/device", Script.fromResponse(Response.fromJson(200, JsonText.object(List.of(
				Map.entry("device_code", JsonText.string("device-code")), Map.entry("user_code", JsonText.string("USER")),
				Map.entry("verification_uri", JsonText.string(server.uri("/verify").toString())),
				Map.entry("expires_in", "600"), Map.entry("interval", "1"))))));
		return assertInstanceOf(OidcDeviceAuthenticationStartResult.Started.class, client.beginDeviceAuthenticationResult()).getDeviceAuthentication();
	}

	private static @NonNull OidcDevicePollResult pollWhenDue(@NonNull OidcDeviceAuthentication grant) throws InterruptedException {
		OidcDevicePollResult result = grant.pollResult();
		if (!(result instanceof OidcDevicePollResult.Retryable retry)) return result;
		assertEquals(DeviceTokenPollResult.RetryReason.INTERVAL_NOT_ELAPSED, retry.getReason());
		TimeUnit.NANOSECONDS.sleep(retry.getRetryAfter().toNanos());
		return grant.pollResult();
	}

	private static @NonNull OidcAuthenticationResult complete(@NonNull OidcClient client, @NonNull AuthorizationRedirect redirect) throws Exception {
		AuthorizationResponse callback = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult(
				"state=" + parameter(redirect, "state") + "&code=one-time-code")).getResponse();
		StateSealer sealer = TestSealers.fromFixedKey();
		return client.completeAuthenticationResult(callback, PendingAuthorizationSource.fromSealedForm(
				redirect.getPendingAuthorization().toSealedForm(sealer, "pending"), sealer, "pending"), CALLBACK);
	}

	/** A stored session, so that a refresh test starts without a login request. */
	private static @NonNull OidcSessionReference session(@NonNull TestHttpsServer server) {
		return assertInstanceOf(OidcSessionReferenceParseResult.Succeeded.class, OidcSessionReference.fromSerializedFormResult(
				"{\"v\":3,\"client_id\":\"client\",\"claims\":{\"iss\":" + JsonText.string(server.getBaseUri().toString())
						+ ",\"sub\":\"subject\",\"aud\":\"client\",\"iat\":" + NOW.getEpochSecond()
						+ "},\"required_acr_values\":[]}")).getReference();
	}

	private static void respondWithTokens(@NonNull TestHttpsServer server, @NonNull String idToken) {
		server.script("/token", Script.fromResponse(Response.fromJson(200, JsonText.object(List.of(
				Map.entry("access_token", JsonText.string("new-access")), Map.entry("token_type", JsonText.string("Bearer")),
				Map.entry("id_token", JsonText.string(idToken)))))));
	}

	private static @NonNull String idToken(@NonNull TestHttpsServer server, @Nullable String nonce) {
		List<Map.Entry<String, String>> claims = new ArrayList<>(List.of(
				Map.entry("iss", JsonText.string(server.getBaseUri().toString())), Map.entry("aud", JsonText.string("client")),
				Map.entry("sub", JsonText.string("subject")), Map.entry("iat", Long.toString(NOW.getEpochSecond())),
				Map.entry("exp", Long.toString(NOW.plusSeconds(3_600).getEpochSecond()))));
		if (nonce != null) claims.add(Map.entry("nonce", JsonText.string(nonce)));
		return TestJws.withAlgorithm(TestJws.Algorithm.RS256).kid("key").payload(JsonText.object(claims)).sign(Fixture.IDP_SIGNING_RSA_2048.getPrivateKey());
	}

	private static @NonNull Response keySet() { return Response.fromJwks(rsa("RS256")); }

	private static @NonNull String rsa(@NonNull String algorithm) {
		return TestJwk.withFixture(Fixture.IDP_SIGNING_RSA_2048).kid("key").alg(algorithm).toKeySetJson();
	}

	private static @NonNull QueryParameters form(@NonNull TestHttpsServer server) throws Exception {
		return QueryParameters.parse(server.getRequests("/token").get(0).getBodyAsString());
	}

	private static @NonNull String parameter(@NonNull AuthorizationRedirect redirect, @NonNull String name) throws Exception {
		return QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValues(name).get(0);
	}

	private static @NonNull List<@NonNull String> paths(@NonNull TestHttpsServer server) {
		return server.getRequests().stream().map(request -> request.getUri().getPath()).toList();
	}
}
