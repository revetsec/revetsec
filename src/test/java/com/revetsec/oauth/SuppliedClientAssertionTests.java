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
import com.revetsec.internal.http.Deadline;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.oidc.OidcClient;
import com.revetsec.oidc.OidcCompatibilityMode;
import com.revetsec.oidc.OidcProviderMetadata;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestTls;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

import static com.revetsec.oauth.WorkloadFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

/** A client assertion issued by a platform: what is sent, what is refused before anything is sent, and in which order. */
final class SuppliedClientAssertionTests {
	private enum RequestKind {
		CODE("/token"), REFRESH("/token"), CLIENT_CREDENTIALS("/token"), DEVICE_START("/device"), DEVICE_POLL("/token"),
		JWT_BEARER("/token"), TOKEN_EXCHANGE("/token"), PUSHED_AUTHORIZATION("/push"), REVOCATION("/revoke"), INTROSPECTION("/introspect");

		private final String path;
		RequestKind(@NonNull String path) { this.path = path; }
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> everyAuthenticatedRequestSendsOneCurrentAssertionUnchanged() {
		return Stream.of(RequestKind.values()).map(kind -> DynamicTest.dynamicTest(kind.name(), () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				List<Duration> budgets = new ArrayList<>();
				Events events = new Events();
				// Each call returns another token, so a cached one would show.
				ClientAuthentication authentication = ClientAuthentication.fromClientAssertion(budget -> {
					budgets.add(budget);
					return assertion(NOW.plusSeconds(budgets.size()));
				}, AUDIENCE);
				OAuthClient client = client(metadata(server).build(), authentication).observer(events)
						.redirectUri(server.uri("/callback"))
						.requirePushedAuthorizationRequests(kind == RequestKind.PUSHED_AUTHORIZATION).build();
				for (int request = 1; request <= 2; request++) {
					assertEquals(request - 1, budgets.size());
					send(kind, client, server);
					assertEquals(request, budgets.size());
					assertEquals(request, server.getHitCount(kind.path));
					QueryParameters form = form(server, kind.path);
					assertEquals(List.of(CLIENT), form.getValues("client_id"));
					assertEquals(List.of("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"), form.getValues("client_assertion_type"));
					assertEquals(List.of(assertion(NOW.plusSeconds(request))), form.getValues("client_assertion"));
					assertEquals(List.of(), form.getValues("client_secret"));
					assertTrue(server.getRequests(kind.path).get(request - 1).getHeader("Authorization").isEmpty());
				}
				assertEquals(2, server.getRequests().size());
				for (Duration budget : budgets)
					assertTrue(budget.compareTo(Duration.ZERO) > 0 && budget.compareTo(Duration.ofSeconds(15)) <= 0);
				assertEquals(4, events.names.size(), () -> events.names.toString());
			}
		}));
	}

	@Test void aRejectedRequestIsNotRepeatedWithAnotherAssertion() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			AtomicInteger calls = new AtomicInteger();
			OAuthClient client = client(metadata(server).build(), ClientAuthentication.fromClientAssertion(budget -> {
				calls.incrementAndGet();
				return assertion();
			}, AUDIENCE)).build();
			respond(server, "/token", 401, "{\"error\":\"invalid_client\"}");
			assertEquals(OAuthEndpointError.INVALID_CLIENT, assertInstanceOf(OAuthTokenRequestResult.Rejected.class,
					client.requestClientCredentialsResult(noOptions())).getError());
			assertEquals(1, calls.get());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> anUnusableAssertionIsNeverSent() {
		String quoted = "\"" + AUDIENCE + "\"";
		Instant later = NOW.plusSeconds(600);
		String usable = assertion();
		String[] parts = usable.split("\\.", -1);
		OAuthException.Reason malformed = OAuthException.Reason.CLIENT_ASSERTION_MALFORMED;
		OAuthException.Reason audience = OAuthException.Reason.CLIENT_ASSERTION_AUDIENCE_MISMATCH;
		OAuthException.Reason expired = OAuthException.Reason.CLIENT_ASSERTION_EXPIRED;
		Map<String, Map.Entry<String, OAuthException.Reason>> cases = new LinkedHashMap<>();
		cases.put("empty", Map.entry("", malformed));
		cases.put("a secret that is not a JWT", Map.entry("TEST-ONLY-opaque", malformed));
		cases.put("a line ending", Map.entry(usable + "\n", malformed));
		cases.put("padded base64", Map.entry(usable + "=", malformed));
		cases.put("non-canonical base64", Map.entry(parts[0] + "." + parts[1] + ".QR", malformed));
		cases.put("no signature", Map.entry(parts[0] + "." + parts[1] + ".", malformed));
		cases.put("two segments", Map.entry(parts[0] + "." + parts[1], malformed));
		cases.put("an encrypted token", Map.entry("QUJD.QUJD.QUJD.QUJD.QUJD", malformed));
		cases.put("claims that are not an object", Map.entry(jwt("[]"), malformed));
		cases.put("repeated claim", Map.entry(jwt("{\"aud\":\"x\",\"aud\":" + quoted + ",\"exp\":" + later.getEpochSecond() + "}"), malformed));
		cases.put("no expiry", Map.entry(jwt("{\"aud\":" + quoted + "}"), malformed));
		cases.put("expiry as text", Map.entry(jwt("{\"aud\":" + quoted + ",\"exp\":\"" + later.getEpochSecond() + "\"}"), malformed));
		cases.put("one character too many", Map.entry(sized(65_537), malformed));
		cases.put("no audience", Map.entry(jwt("{\"exp\":" + later.getEpochSecond() + "}"), audience));
		cases.put("another audience", Map.entry(assertion("\"https://kubernetes.default.svc\"", later), audience));
		cases.put("another case", Map.entry(assertion("\"api://azureadtokenexchange\"", later), audience));
		cases.put("a longer audience", Map.entry(assertion("\"" + AUDIENCE + "/x\"", later), audience));
		cases.put("a second audience", Map.entry(assertion("[" + quoted + ",\"https://kubernetes.default.svc\"]", later), audience));
		cases.put("the audience twice", Map.entry(assertion("[" + quoted + "," + quoted + "]", later), audience));
		cases.put("expired this second", Map.entry(assertion(NOW), expired));
		// The earlier check decides when two fail, so the reason names the first thing to fix.
		cases.put("expired and for another audience", Map.entry(assertion("\"other\"", NOW.minusSeconds(1)), audience));
		return cases.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				Events events = new Events();
				OAuthClient client = client(metadata(server).build(),
						ClientAuthentication.fromClientAssertion(budget -> entry.getValue().getKey(), AUDIENCE)).observer(events).build();
				OAuthConfigurationException failure = assertThrows(OAuthConfigurationException.class,
						() -> client.requestClientCredentialsResult(noOptions()));
				assertEquals(entry.getValue().getValue(), failure.getReason());
				assertNull(failure.getCause());
				assertFalse(failure.isTemporaryCondition());
				events.assertFailed(failure, "preparation failed TOKEN");
				assertEquals(0, server.getRequests().size());
			}
		}));
	}

	@Test void theLongestAssertionAndASingleElementAudienceArrayAreSent() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 200, TOKENS);
			for (String usable : List.of(sized(65_536), assertion("[\"" + AUDIENCE + "\"]", NOW.plusSeconds(1)))) {
				assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client(metadata(server).build(),
						ClientAuthentication.fromClientAssertion(budget -> usable, AUDIENCE)).build()
						.requestClientCredentialsResult(noOptions()));
				assertEquals(List.of(usable), form(server, "/token").getValues("client_assertion"));
			}
		}
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> anEndpointThatMustNotReceiveAnAssertionIsRefusedBeforeTheProviderIsCalled() {
		URI foreign = URI.create("https://collector.example/token");
		Map<String, RequestKind> cases = new LinkedHashMap<>();
		cases.put("token endpoint on another host", RequestKind.CLIENT_CREDENTIALS);
		cases.put("pushed authorization endpoint on another host", RequestKind.PUSHED_AUTHORIZATION);
		cases.put("device endpoint on another host", RequestKind.DEVICE_START);
		cases.put("revocation endpoint on another host", RequestKind.REVOCATION);
		cases.put("introspection endpoint on another host", RequestKind.INTROSPECTION);
		cases.put("introspection beside a foreign token endpoint", RequestKind.INTROSPECTION);
		cases.put("token endpoint with other methods", RequestKind.CLIENT_CREDENTIALS);
		cases.put("token endpoint without a method list", RequestKind.REFRESH);
		cases.put("revocation endpoint without a method list", RequestKind.REVOCATION);
		cases.put("introspection endpoint with other methods", RequestKind.INTROSPECTION);
		return cases.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				AuthorizationServerMetadata.Builder usual = metadata(server);
				AuthorizationServerMetadata.Builder metadata = switch (entry.getKey()) {
					case "token endpoint on another host", "introspection beside a foreign token endpoint" -> usual.tokenEndpoint(foreign);
					case "pushed authorization endpoint on another host" -> usual.pushedAuthorizationRequestEndpoint(foreign);
					case "device endpoint on another host" -> usual.deviceAuthorizationEndpoint(foreign);
					case "revocation endpoint on another host" -> usual.revocationEndpoint(foreign);
					case "introspection endpoint on another host" -> usual.introspectionEndpoint(foreign);
					case "token endpoint with other methods" -> usual.tokenEndpointAuthMethodsSupported(Set.of("client_secret_basic"));
					case "token endpoint without a method list" -> usual.tokenEndpointAuthMethodsSupported(null);
					case "revocation endpoint without a method list" -> usual.revocationEndpointAuthMethodsSupported(null);
					default -> usual.introspectionEndpointAuthMethodsSupported(Set.of("client_secret_basic"));
				};
				Events events = new Events();
				AtomicInteger calls = new AtomicInteger();
				OAuthClient client = client(metadata.build(), ClientAuthentication.fromClientAssertion(budget -> {
					calls.incrementAndGet();
					return assertion();
				}, AUDIENCE)).observer(events).redirectUri(server.uri("/callback"))
						.requirePushedAuthorizationRequests(entry.getValue() == RequestKind.PUSHED_AUTHORIZATION).build();
				OAuthConfigurationException failure = assertThrows(OAuthConfigurationException.class,
						() -> send(entry.getValue(), client, server));
				assertEquals(OAuthException.Reason.CLIENT_ASSERTION_ENDPOINT_MISMATCH, failure.getReason());
				assertEquals(0, calls.get());
				assertEquals(1, events.names.size());
				assertTrue(events.names.get(0).startsWith("preparation failed"));
				assertEquals(0, server.getRequests().size());
			}
		}));
	}

	@Test void introspectionAcceptsAnAbsentMethodList() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OAuthClient client = client(metadata(server).introspectionEndpointAuthMethodsSupported(null).build(),
					ClientAuthentication.fromClientAssertion(budget -> assertion(), AUDIENCE)).build();
			send(RequestKind.INTROSPECTION, client, server);
			assertEquals(List.of(assertion()), form(server, "/introspect").getValues("client_assertion"));
		}
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> expiryIsCheckedAgainImmediatelyBeforeTheRequestIsSubmitted() {
		return Stream.of(RequestKind.CLIENT_CREDENTIALS, RequestKind.INTROSPECTION).map(kind -> DynamicTest.dynamicTest(kind.name(), () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				TestClock clock = TestClock.fromInstant(NOW);
				AtomicInteger advance = new AtomicInteger();
				Events events = new Events();
				AccessTokenObserver observer = new AccessTokenObserver() {
					@Override public void willRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri) {
						events.willRequestEndpoint(endpoint, uri);
						clock.advance(Duration.ofNanos(advance.get()));
					}
					@Override public void didFailEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri,
							@NonNull OAuthException failure, @NonNull Duration elapsed) {
						events.didFailEndpoint(endpoint, uri, failure, elapsed);
					}
					@Override public void didFailClientAssertionPreparation(@NonNull OAuthEndpoint endpoint, @NonNull OAuthException failure) {
						events.didFailClientAssertionPreparation(endpoint, failure);
					}
				};
				OAuthClient client = client(metadata(server).build(), ClientAuthentication.fromClientAssertion(
						budget -> assertion(NOW.plusSeconds(1)), AUDIENCE)).clock(clock).observer(observer).build();
				advance.set(999_999_999);
				send(kind, client, server);
				assertEquals(1, server.getHitCount(kind.path));
				events.names.clear();
				advance.set(1);
				OAuthConfigurationException failure = assertThrows(OAuthConfigurationException.class, () -> send(kind, client, server));
				assertEquals(OAuthException.Reason.CLIENT_ASSERTION_EXPIRED, failure.getReason());
				String endpoint = kind == RequestKind.INTROSPECTION ? "INTROSPECTION" : "TOKEN";
				events.assertFailed(failure, "will " + endpoint, "failed " + endpoint);
				assertEquals(1, server.getHitCount(kind.path));
			}
		}));
	}

	@SuppressWarnings("NullAway") // A provider that breaks its contract must not break the caller's.
	@TestFactory @NonNull Stream<@NonNull DynamicTest> aFailingProviderReportsOneFixedReason() {
		return Stream.of("null", "exception", "error", "interrupt", "virtual machine error").map(mode -> DynamicTest.dynamicTest(mode, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				Events events = new Events();
				OAuthClient client = client(metadata(server).build(), ClientAuthentication.fromClientAssertion(budget -> {
					switch (mode) {
						case "exception" -> throw new IllegalStateException(assertion());
						case "error" -> throw new AssertionError(assertion());
						case "virtual machine error" -> throw new OutOfMemoryError("TEST-ONLY-fatal");
						case "interrupt" -> {
							Thread.currentThread().interrupt();
							return assertion();
						}
						default -> { return null; }
					}
				}, AUDIENCE)).observer(events).build();
				if (mode.equals("virtual machine error")) {
					assertThrows(OutOfMemoryError.class, () -> client.requestClientCredentialsResult(noOptions()));
					assertEquals(List.of(), events.names);
				} else {
					try {
						OAuthException failure = assertThrows(OAuthException.class, () -> client.requestClientCredentialsResult(noOptions()));
						assertEquals(mode.equals("interrupt") ? OAuthException.Reason.INTERRUPTED
								: OAuthException.Reason.CLIENT_ASSERTION_UNAVAILABLE, failure.getReason());
						assertNull(failure.getCause());
						assertEquals(0, failure.getSuppressed().length);
						assertFalse(failure.toString().contains(assertion()));
						events.assertFailed(failure, "preparation failed TOKEN");
						assertEquals(mode.equals("interrupt"), Thread.currentThread().isInterrupted());
					} finally {
						Thread.interrupted();
					}
				}
				assertEquals(0, server.getRequests().size());
			}
		}));
	}

	@Test void aLateResultIsDiscardedAndNoTimeMeansNoCall() {
		OAuthClient client = client(AuthorizationServerMetadata.withIssuer("https://issuer.example")
				.tokenEndpoint(URI.create("https://issuer.example/token")).build(), secret()).build();
		ResourceServerMetadata target = new ResourceServerMetadata("https://issuer.example", URI.create("https://issuer.example/token"),
				Set.of("private_key_jwt"), null, null);
		AtomicInteger calls = new AtomicInteger();
		ClientAuthentication late = ClientAuthentication.fromClientAssertion(budget -> {
			calls.incrementAndGet();
			long start = System.nanoTime();
			while (System.nanoTime() - start <= budget.toNanos()) Thread.onSpinWait();
			return assertion();
		}, AUDIENCE);
		for (Duration total : List.of(Duration.ZERO, Duration.ofMillis(200)))
			assertEquals(OAuthException.Reason.NETWORK_FAILURE, assertThrows(OAuthTransportException.class,
					() -> SuppliedClientAssertion.prepare(late, target, OAuthEndpoint.TOKEN, client.resourceSettings(),
							Deadline.fromNow(total))).getReason());
		assertEquals(1, calls.get());
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> aLoginStartSaysWhetherTryingAgainCanHelp() {
		Map<String, String> cases = new LinkedHashMap<>();
		cases.put("CLIENT_ASSERTION_UNAVAILABLE", "");
		cases.put("CLIENT_ASSERTION_EXPIRED", assertion(NOW));
		cases.put("CLIENT_ASSERTION_MALFORMED", "TEST-ONLY-opaque");
		cases.put("CLIENT_ASSERTION_AUDIENCE_MISMATCH", assertion("\"other\"", NOW.plusSeconds(60)));
		return cases.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				OAuthException.Reason reason = OAuthException.Reason.valueOf(entry.getKey());
				OAuthClient client = client(metadata(server).build(), ClientAuthentication.fromClientAssertion(budget -> {
					if (entry.getValue().isEmpty()) throw new IllegalStateException("TEST-ONLY-offline");
					return entry.getValue();
				}, AUDIENCE)).redirectUri(server.uri("/callback")).requirePushedAuthorizationRequests(true).build();
				AuthorizationStartResult result = client.beginAuthorizationResult();
				if (reason == OAuthException.Reason.CLIENT_ASSERTION_UNAVAILABLE || reason == OAuthException.Reason.CLIENT_ASSERTION_EXPIRED)
					assertEquals(reason, assertInstanceOf(AuthorizationStartResult.Unavailable.class, result).getReason());
				else assertEquals(reason, assertInstanceOf(AuthorizationStartResult.Rejected.class, result).getReason());
				assertEquals(0, server.getRequests().size());
			}
		}));
	}

	@Test void aDevicePollWaitsForAReplacedAssertionAndFinishesOnAWrongOne() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 400, "{\"error\":\"authorization_pending\"}");
			List<String> assertions = new ArrayList<>(List.of("", assertion(NOW), assertion(), "TEST-ONLY-opaque"));
			AuthorizationServerMetadata metadata = metadata(server).build();
			OAuthClient client = client(metadata, ClientAuthentication.fromClientAssertion(budget -> {
				String next = assertions.remove(0);
				if (next.isEmpty()) throw new IllegalStateException("TEST-ONLY-offline");
				return next;
			}, AUDIENCE)).build();
			AtomicLong now = new AtomicLong();
			DeviceAuthorization grant = device(client, metadata, now);
			for (DeviceTokenPollResult.RetryReason reason : List.of(DeviceTokenPollResult.RetryReason.CLIENT_ASSERTION_UNAVAILABLE,
					DeviceTokenPollResult.RetryReason.CLIENT_ASSERTION_UNAVAILABLE, DeviceTokenPollResult.RetryReason.AUTHORIZATION_PENDING)) {
				now.addAndGet(Duration.ofSeconds(5).toNanos());
				DeviceTokenPollResult.Retryable retry = assertInstanceOf(DeviceTokenPollResult.Retryable.class, grant.pollResult());
				assertEquals(reason, retry.getReason());
				assertEquals(Duration.ofSeconds(5), retry.getRetryAfter());
			}
			assertEquals(1, server.getHitCount("/token"));
			now.addAndGet(Duration.ofSeconds(5).toNanos());
			assertEquals(OAuthException.Reason.CLIENT_ASSERTION_MALFORMED,
					assertThrows(OAuthConfigurationException.class, grant::pollResult).getReason());
			assertInstanceOf(DeviceTokenPollResult.Closed.class, grant.pollResult());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	@Test void anEmptyTokenFileEndsNeitherADevicePollNorALoginStart(@TempDir @NonNull Path directory) throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 200, TOKENS);
			Path file = Files.writeString(directory.resolve("token"), "");
			AuthorizationServerMetadata metadata = metadata(server).build();
			OAuthClient client = client(metadata, ClientAuthentication.fromClientAssertion(ClientAssertionProvider.fromFile(file), AUDIENCE))
					.redirectUri(server.uri("/callback")).requirePushedAuthorizationRequests(true).build();
			assertEquals(OAuthException.Reason.CLIENT_ASSERTION_UNAVAILABLE,
					assertInstanceOf(AuthorizationStartResult.Unavailable.class, client.beginAuthorizationResult()).getReason());
			AtomicLong now = new AtomicLong();
			DeviceAuthorization grant = device(client, metadata, now);
			now.addAndGet(Duration.ofSeconds(5).toNanos());
			assertEquals(DeviceTokenPollResult.RetryReason.CLIENT_ASSERTION_UNAVAILABLE,
					assertInstanceOf(DeviceTokenPollResult.Retryable.class, grant.pollResult()).getReason());
			assertEquals(0, server.getRequests().size());
			Files.writeString(file, assertion() + "\n");
			now.addAndGet(Duration.ofSeconds(5).toNanos());
			assertInstanceOf(DeviceTokenPollResult.Succeeded.class, grant.pollResult());
		}
	}

	@Test void aDevicePollSurvivesAnAssertionThatExpiresJustBeforeSubmission() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 200, TOKENS);
			TestClock clock = TestClock.fromInstant(NOW);
			AtomicInteger requests = new AtomicInteger();
			AuthorizationServerMetadata metadata = metadata(server).build();
			OAuthClient client = client(metadata, ClientAuthentication.fromClientAssertion(
					budget -> assertion(clock.instant().plusSeconds(1)), AUDIENCE)).clock(clock).observer(new OAuthObserver() {
						@Override public void willRequestEndpoint(@NonNull OAuthEndpoint endpoint, @NonNull URI uri) {
							if (requests.getAndIncrement() == 0) clock.advance(Duration.ofSeconds(1));
						}
					}).build();
			AtomicLong now = new AtomicLong();
			DeviceAuthorization grant = device(client, metadata, now);
			now.addAndGet(Duration.ofSeconds(5).toNanos());
			assertEquals(DeviceTokenPollResult.RetryReason.CLIENT_ASSERTION_UNAVAILABLE,
					assertInstanceOf(DeviceTokenPollResult.Retryable.class, grant.pollResult()).getReason());
			assertEquals(0, server.getHitCount("/token"));
			now.addAndGet(Duration.ofSeconds(5).toNanos());
			assertInstanceOf(DeviceTokenPollResult.Succeeded.class, grant.pollResult());
		}
	}

	@Test void hmacIdTokensAreRefusedWithoutCallingTheProvider() {
		ClientAuthentication authentication = ClientAuthentication.fromClientAssertion(
				budget -> fail("Building a client must not request an assertion."), AUDIENCE);
		OidcProviderMetadata metadata = OidcProviderMetadata.withIssuer("https://issuer.example")
				.authorizationEndpoint(URI.create("https://issuer.example/authorize")).tokenEndpoint(URI.create("https://issuer.example/token"))
				.jwksUri(URI.create("https://issuer.example/keys")).idTokenSigningAlgValuesSupported(Set.of("HS256", "RS256")).build();
		assertThrows(IllegalArgumentException.class, () -> OidcClient.withProviderMetadata(metadata).clientId(CLIENT)
				.clientAuthentication(authentication).idTokenSigningAlgorithms(Set.of(JwsAlgorithm.HS256))
				.compatibility(Set.of(OidcCompatibilityMode.HMAC_ID_TOKENS)).redirectUri(URI.create("https://app.example/callback")).build());
	}

	@Test void metadataFailuresAreReportedForAClientThatNeedsAnAssertion() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			Events events = new Events();
			OAuthClient client = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId(CLIENT)
					.clientAuthentication(ClientAuthentication.fromClientAssertion(budget -> fail("No endpoint is known yet."), AUDIENCE))
					.httpClient(TestTls.httpClient()).clock(CLOCK).observer(events).build();
			assertThrows(OAuthException.class, () -> client.requestClientCredentialsResult(noOptions()));
			assertEquals("preparation failed TOKEN", events.names.get(events.names.size() - 1));
		}
	}

	@SuppressWarnings("NullAway") // Deliberately violates required-null contracts.
	@Test void theFactoryChecksItsArgumentsAndReleasesNothing() {
		ClientAssertionProvider provider = budget -> assertion();
		assertThrows(NullPointerException.class, () -> ClientAuthentication.fromClientAssertion(null, AUDIENCE));
		assertThrows(NullPointerException.class, () -> ClientAuthentication.fromClientAssertion(provider, null));
		for (String audience : List.of("", "a\nb", "a\u0000", "a\u007f", "\u0085"))
			assertThrows(IllegalArgumentException.class, () -> ClientAuthentication.fromClientAssertion(provider, audience));
		ClientAuthentication authentication = ClientAuthentication.fromClientAssertion(provider, AUDIENCE);
		assertEquals("ClientAuthentication{secret=<redacted>}", authentication.toString());
		assertFalse(authentication.isPublicClient());
		assertFalse(authentication.isPrivateKeyJwt());
		assertFalse(new SuppliedClientAssertion(assertion(), NOW).toString().contains(assertion()));
	}

	@SuppressWarnings("NullAway") // Deliberately violates a required-null contract.
	@Test void onlyTheFourSuppliedAssertionReasonsHaveThisFactoryAndEachIsCopiedForOtherCallers() {
		Set<OAuthException.Reason> selected = Set.of(OAuthException.Reason.CLIENT_ASSERTION_UNAVAILABLE,
				OAuthException.Reason.CLIENT_ASSERTION_MALFORMED, OAuthException.Reason.CLIENT_ASSERTION_AUDIENCE_MISMATCH,
				OAuthException.Reason.CLIENT_ASSERTION_EXPIRED);
		for (OAuthException.Reason reason : OAuthException.Reason.values()) {
			if (!selected.contains(reason)) {
				assertThrows(IllegalArgumentException.class, () -> OAuthConfigurationException.fromSuppliedAssertion(reason));
				continue;
			}
			OAuthConfigurationException failure = OAuthConfigurationException.fromSuppliedAssertion(reason);
			OAuthException copy = OAuthHttpErrors.copyForCaller(failure);
			assertNotSame(failure, copy);
			assertInstanceOf(OAuthConfigurationException.class, copy);
			assertEquals(reason, copy.getReason());
			assertEquals(reason.category(), copy.getCategory());
			assertFalse(copy.isTemporaryCondition());
		}
		assertThrows(NullPointerException.class, () -> OAuthConfigurationException.fromSuppliedAssertion(null));
	}

	/** Sends one successful request of this kind. */
	private static void send(@NonNull RequestKind kind, @NonNull OAuthClient client, @NonNull TestHttpsServer server) throws Exception {
		respond(server, "/token", 200, TOKENS);
		switch (kind) {
			case CODE -> {
				PendingAuthorization pending = client.beginAuthorization().getPendingAuthorization();
				AuthorizationResponse response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
						AuthorizationResponse.fromQueryStringResult("code=TEST-ONLY-code&state="
								+ URLEncoder.encode(pending.state(), StandardCharsets.UTF_8))).getResponse();
				InMemoryPendingAuthorizationStore store = InMemoryPendingAuthorizationStore.builder().clock(CLOCK).build();
				assertEquals(PendingAuthorizationSaveResult.SAVED, pending.saveToResult(store, "browser"));
				assertInstanceOf(AuthorizationCompletionResult.Succeeded.class, client.completeAuthorizationResult(response,
						PendingAuthorizationSource.fromStore(store, "browser"), server.uri("/callback")));
			}
			case REFRESH -> assertInstanceOf(OAuthTokenRequestResult.Succeeded.class,
					client.refreshResult(RefreshToken.fromValue("TEST-ONLY-refresh"), noOptions()));
			case CLIENT_CREDENTIALS -> assertInstanceOf(OAuthTokenRequestResult.Succeeded.class,
					client.requestClientCredentialsResult(noOptions()));
			case DEVICE_START -> {
				respond(server, "/device", 200, "{\"device_code\":\"TEST-ONLY-device\",\"user_code\":\"AB-C9\","
						+ "\"verification_uri\":\"https://verify.example/enter\",\"expires_in\":600}");
				assertInstanceOf(DeviceAuthorizationResult.Started.class, client.beginDeviceAuthorizationResult(noOptions()));
			}
			case DEVICE_POLL -> {
				AtomicLong now = new AtomicLong();
				DeviceAuthorization grant = device(client, metadata(server).build(), now);
				now.addAndGet(Duration.ofSeconds(5).toNanos());
				assertInstanceOf(DeviceTokenPollResult.Succeeded.class, grant.pollResult());
			}
			case JWT_BEARER -> assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestJwtBearerResult(
					SecurityToken.fromBearerToken(Phase2Fixtures.bearer("TEST-ONLY-subject")), noOptions()));
			case TOKEN_EXCHANGE -> {
				respond(server, "/token", 200, "{\"access_token\":\"TEST-ONLY-issued\",\"token_type\":\"Bearer\","
						+ "\"issued_token_type\":\"urn:ietf:params:oauth:token-type:access_token\"}");
				assertInstanceOf(OAuthTokenExchangeResult.AccessTokenIssued.class, client.requestTokenExchangeResult(
						TokenExchangeRequest.withSubjectToken(SecurityToken.fromBearerToken(Phase2Fixtures.bearer("TEST-ONLY-subject"))).build(),
						noOptions()));
			}
			case PUSHED_AUTHORIZATION -> {
				respond(server, "/push", 201, "{\"request_uri\":\"urn:example:pushed\",\"expires_in\":60}");
				assertNotNull(client.beginAuthorization());
			}
			case REVOCATION -> {
				respond(server, "/revoke", 200, "{}");
				assertInstanceOf(OAuthRevocationResult.Succeeded.class, client.revokeResult("TEST-ONLY-token", TokenTypeHint.ACCESS_TOKEN));
			}
			case INTROSPECTION -> {
				respond(server, "/introspect", 200, "{\"active\":true,\"aud\":\"resource\"}");
				assertInstanceOf(AccessTokenValidationResult.Succeeded.class, TokenIntrospectionClient.withOAuthClient(client)
						.expectedAudiences(Set.of("resource")).build().validateResult(Phase2Fixtures.bearer("TEST-ONLY-opaque")));
			}
		}
	}

	private static @NonNull DeviceAuthorization device(@NonNull OAuthClient client, @NonNull AuthorizationServerMetadata metadata,
			@NonNull AtomicLong now) {
		return new DeviceAuthorization(client, metadata, Set.of(), "TEST-ONLY-device", "code", URI.create("https://verify.example"),
				null, Duration.ofMinutes(2), Duration.ofSeconds(5), now.get(), now::get);
	}

	/** A usable assertion of exactly this length. Padding and signature together reach every length. */
	private static @NonNull String sized(int length) {
		for (int signature = 24; signature < 28; signature++) {
			String end = "." + "A".repeat(signature);
			for (int padding = Math.max(0, (length - 400) * 3 / 4); padding < length; padding++) {
				String candidate = encode("{}") + "." + encode("{\"aud\":\"" + AUDIENCE + "\",\"exp\":" + NOW.plusSeconds(60).getEpochSecond()
						+ ",\"padding\":\"" + "x".repeat(padding) + "\"}") + end;
				if (candidate.length() == length) return candidate;
				if (candidate.length() > length) break;
			}
		}
		throw new AssertionError("No assertion of " + length + " characters.");
	}
}
