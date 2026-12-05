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

import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.oidc.OidcAuthenticationOptions;
import com.revetsec.oidc.OidcClient;
import com.revetsec.oidc.OidcObserver;
import com.revetsec.oidc.OidcProviderMetadata;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestSealers;
import com.revetsec.testing.TestTls;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.*;

final class PushedAuthorizationRequestTests {
	private static final URI CALLBACK = URI.create("https://app.example/callback");
	private static final String REFERENCE = "urn:example:One+Two?x=a%2Fb&y=z";
	private static final String SUCCESS = "{\"request_uri\":\"" + REFERENCE + "\",\"expires_in\":60}";

	@Test void serverRequiredDiscoveryPushesTheWholeRequestAndCompletesWithTheOriginalVerifier() throws Exception {
		try (var server = TestHttpsServer.start()) {
			String issuer = server.getBaseUri().toString();
			String discovery = """
					{"issuer":"%s","authorization_endpoint":"%s","token_endpoint":"%s",
					 "pushed_authorization_request_endpoint":"%s","require_pushed_authorization_requests":true}
					""".formatted(issuer, server.uri("/authorize?tenant=one?"), server.uri("/token"), server.uri("/par"));
			json(server, "/.well-known/oauth-authorization-server", 200, discovery);
			json(server, "/par", 201, SUCCESS);
			json(server, "/token", 200, "{\"access_token\":\"issued\",\"token_type\":\"Bearer\"}");
			var client = OAuthClient.withIssuer(issuer).clientId("client").redirectUri(CALLBACK)
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).pendingAuthorizationLifetime(Duration.ofMinutes(5)).build();
			var options = AuthorizationRequestOptions.builder().scopes(Set.of("read"))
					.resources(List.of(URI.create("https://api.example/a"), URI.create("https://api.example/b")))
					.loginHint("person@example.test").additionalParameters(Map.of("custom", "space + slash/")).build();
			var redirect = client.beginAuthorization(options);
			var pending = redirect.getPendingAuthorization();
			Duration remaining = redirect.getRemainingPushedRequestUriLifetime().orElseThrow();
			assertTrue(remaining.compareTo(Duration.ZERO) > 0 && remaining.compareTo(Duration.ofSeconds(60)) <= 0);
			var query = QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery());
			assertEquals(Map.of("tenant", List.of("one?"), "client_id", List.of("client"), "request_uri", List.of(REFERENCE)), query.getValuesByName());
			var post = server.getRequests("/par").get(0);
			assertEquals("POST", post.getMethod());
			assertTrue(post.getHeader("Authorization").orElseThrow().startsWith("Basic "));
			var form = QueryParameters.parse(post.getBodyAsString());
			assertEquals(List.of("client"), form.getValues("client_id"));
			assertEquals(List.of("code"), form.getValues("response_type"));
			assertEquals(List.of(CALLBACK.toString()), form.getValues("redirect_uri"));
			assertEquals(List.of(pending.state()), form.getValues("state"));
			assertEquals(List.of("S256"), form.getValues("code_challenge_method"));
			assertEquals(List.of(OAuthClient.challenge(pending.verifier())), form.getValues("code_challenge"));
			assertEquals(List.of("read"), form.getValues("scope"));
			assertEquals(List.of("https://api.example/a", "https://api.example/b"), form.getValues("resource"));
			assertEquals(List.of("person@example.test"), form.getValues("login_hint"));
			assertEquals(List.of("space + slash/"), form.getValues("custom"));
			assertTrue(form.getValues("nonce").isEmpty());
			assertFalse(post.getBodyAsString().contains("secret"));
			assertEquals(Duration.ofMinutes(5), Duration.between(pending.getCreatedAt(), pending.getExpiresAt()));
			assertFalse(redirect.toString().contains(REFERENCE));

			var sealer = TestSealers.fromFixedKey();
			var source = PendingAuthorizationSource.fromSealedForm(pending.toSealedForm(sealer, "par"), sealer, "par");
			var callback = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
					AuthorizationResponse.fromQueryStringResult("code=one&state=" + pending.state())).getResponse();
			assertInstanceOf(AuthorizationCompletionResult.Succeeded.class, client.completeAuthorizationResult(callback, source, CALLBACK));
			assertEquals(List.of(pending.verifier()), QueryParameters.parse(server.getRequests("/token").get(0).getBodyAsString()).getValues("code_verifier"));
			assertEquals(1, server.getHitCount("/par"));
		}
	}

	@Test void oidcRegistrationCanRequireParAndRetainsNonceAndOrderedAssuranceParameters() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var metadata = OidcProviderMetadata.withIssuer(server.getBaseUri().toString()).authorizationEndpoint(server.uri("/authorize"))
					.tokenEndpoint(server.uri("/token")).jwksUri(server.uri("/keys")).pushedAuthorizationRequestEndpoint(server.uri("/par")).build();
			var client = OidcClient.withProviderMetadata(metadata).clientId("client").redirectUri(CALLBACK)
					.clientAuthentication(ClientAuthentication.fromClientSecretPost("secret")).requirePushedAuthorizationRequests(true)
					.httpClient(TestTls.httpClient()).build();
			json(server, "/par", 201, SUCCESS);
			var options = OidcAuthenticationOptions.builder().prompt("login").maxAge(Duration.ofSeconds(60))
					.acrPreferences(List.of("urn:strong", "urn:basic")).build();
			var redirect = client.beginAuthentication(options);
			var form = QueryParameters.parse(server.getRequests("/par").get(0).getBodyAsString());
			assertEquals(List.of("client"), form.getValues("client_id"));
			assertEquals(List.of("secret"), form.getValues("client_secret"));
			assertEquals(List.of(redirect.getPendingAuthorization().nonce()), form.getValues("nonce"));
			assertEquals(List.of("openid"), form.getValues("scope"));
			assertEquals(List.of("60"), form.getValues("max_age"));
			assertEquals(List.of("login"), form.getValues("prompt"));
			assertEquals(List.of("urn:strong urn:basic"), form.getValues("acr_values"));
			assertEquals(Set.of("client_id", "request_uri"), QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValuesByName().keySet());
		}
	}

	@Test void optionalAdvertisementUsesDirectAuthorizationAndRequiredEndpointNeverFallsBack() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var metadata = metadata(server).pushedAuthorizationRequestEndpoint(server.uri("/par")).build();
			assertTrue(QueryParameters.parse(client(metadata).build().beginAuthorization().getAuthorizationUri().getRawQuery()).getValues("request_uri").isEmpty());
			assertEquals(0, server.getHitCount("/par"));
			assertThrows(OAuthValidationException.class, () -> client(metadata(server).build()).requirePushedAuthorizationRequests(true).build().beginAuthorization());
			assertThrows(IllegalArgumentException.class, () -> metadata(server).requirePushedAuthorizationRequests(true).build());
			String incomplete = "{\"issuer\":\"https://as.example\",\"token_endpoint\":\"https://as.example/token\",\"require_pushed_authorization_requests\":";
			for (String flag : List.of("true", "\"true\"", "null", "1"))
				assertInstanceOf(AuthorizationServerMetadataParseResult.Rejected.class,
						AuthorizationServerMetadata.fromJsonResult("https://as.example", incomplete + flag + "}"));
			var required = client(metadata).requirePushedAuthorizationRequests(true).build();
			json(server, "/par", 400, "{\"error\":\"invalid_request\",\"error_description\":\"private detail\"}");
			assertFalse(assertThrows(OAuthErrorResponseException.class, required::beginAuthorization).toString().contains("private detail"));
			assertEquals(1, server.getHitCount("/par"));
			for (String name : List.of("client_secret", "client_assertion", "client_assertion_type", "request_uri"))
				assertThrows(IllegalArgumentException.class, () -> AuthorizationRequestOptions.builder().additionalParameters(Map.of(name, "x")));
		}
	}

	@Test void directSignupRejectsAConflictingFixedPrompt() {
		var metadata = OidcProviderMetadata.withIssuer("https://as.example")
				.authorizationEndpoint(URI.create("https://as.example/authorize?%70rompt=login"))
				.tokenEndpoint(URI.create("https://as.example/token")).jwksUri(URI.create("https://as.example/keys"))
				.promptValuesSupported(Set.of("login", "create")).build();
		var client = OidcClient.withProviderMetadata(metadata).clientId("client").redirectUri(CALLBACK).build();
		var options = OidcAuthenticationOptions.builder().prompt("create").build();
		assertEquals(OAuthException.Reason.METADATA_INVALID,
				assertInstanceOf(AuthorizationStartResult.Rejected.class, client.beginAuthenticationResult(options)).getReason());
	}

	@Test void directAuthorizationPreservesFixedFieldsAndRepeatedResourcesAndRejectsNameCollisions() throws Exception {
		var metadata = AuthorizationServerMetadata.withIssuer("https://as.example")
				.authorizationEndpoint(URI.create("https://as.example/authorize?%74enant=west%2Fone"))
				.tokenEndpoint(URI.create("https://as.example/token")).build();
		var client = client(metadata).resources(List.of(URI.create("https://api.example/a"), URI.create("https://api.example/b"))).build();
		var prepared = assertInstanceOf(AuthorizationStartResult.Prepared.class, client.beginAuthorizationResult());
		String rawQuery = prepared.getRedirect().getAuthorizationUri().getRawQuery();
		assertTrue(rawQuery.startsWith("%74enant=west%2Fone&"));
		assertEquals(List.of("https://api.example/a", "https://api.example/b"), QueryParameters.parse(rawQuery).getValues("resource"));

		var conflicting = AuthorizationRequestOptions.builder().additionalParameters(Map.of("tenant", "east")).build();
		assertEquals(OAuthException.Reason.METADATA_INVALID,
				assertInstanceOf(AuthorizationStartResult.Rejected.class, client.beginAuthorizationResult(conflicting)).getReason());
	}

	@Test void fixedProtocolParametersCannotChangeTheEffectiveBrowserTransaction() throws Exception {
		try (var server = TestHttpsServer.start()) {
			for (String query : List.of("%72esponse_mode=form_post", "response_mode=query&response_mode=query", "scope=extra", "prompt=create", "request_uri=urn:example")) {
				var metadata = metadata(server).authorizationEndpoint(server.uri("/authorize?" + query))
						.pushedAuthorizationRequestEndpoint(server.uri("/par")).build();
				for (boolean pushed : List.of(false, true)) {
					var start = client(metadata).requirePushedAuthorizationRequests(pushed).build().beginAuthorizationResult();
					assertEquals(OAuthException.Reason.METADATA_INVALID, assertInstanceOf(AuthorizationStartResult.Rejected.class, start).getReason());
				}
			}
			var compatible = metadata(server).authorizationEndpoint(server.uri("/authorize?%72esponse_mode=query&tenant=one"))
					.pushedAuthorizationRequestEndpoint(server.uri("/par")).build();
			var direct = client(compatible).build();
			var redirect = direct.beginAuthorization();
			assertTrue(redirect.getRemainingPushedRequestUriLifetime().isEmpty());
			assertEquals(List.of("query"), QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValues("response_mode"));
			assertEquals(AuthorizationRequestOptions.ResponseMode.QUERY, redirect.getPendingAuthorization().responseMode());
			var formPost = AuthorizationRequestOptions.builder().responseMode(AuthorizationRequestOptions.ResponseMode.FORM_POST).build();
			assertInstanceOf(AuthorizationStartResult.Rejected.class, direct.beginAuthorizationResult(formPost));
			assertInstanceOf(AuthorizationStartResult.Rejected.class, client(compatible).requirePushedAuthorizationRequests(true).build().beginAuthorizationResult());
			assertEquals(0, server.getHitCount("/par"));
		}
	}

	@Test void browserStartsCheckThePendingLifetimeAfterObserverWork() {
		var now = TestClock.fromInstant(Instant.parse("2026-01-01T00:00:00Z"));
		Duration lifetime = Duration.ofMinutes(1);
		var observer = new OidcObserver() {
			@Override public void didBeginAuthorization(@NonNull URI endpoint) { now.advance(lifetime); }
		};
		String issuer = "https://as.example";
		URI authorize = URI.create(issuer + "/authorize");
		URI token = URI.create(issuer + "/token");
		var oauth = client(AuthorizationServerMetadata.withIssuer(issuer).authorizationEndpoint(authorize).tokenEndpoint(token).build())
				.pendingAuthorizationLifetime(lifetime).clock(now).observer(observer).build();
		var oidc = OidcClient.withProviderMetadata(OidcProviderMetadata.withIssuer(issuer).authorizationEndpoint(authorize)
				.tokenEndpoint(token).jwksUri(URI.create(issuer + "/keys")).build()).clientId("client").redirectUri(CALLBACK)
				.pendingAuthorizationLifetime(lifetime).clock(now).observer(observer).build();
		for (var start : List.<Supplier<AuthorizationStartResult>>of(oauth::beginAuthorizationResult, oidc::beginAuthenticationResult))
			assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_EXPIRED, assertInstanceOf(AuthorizationStartResult.Unavailable.class, start.get()).getReason());
	}

	@Test void typedStartsReportProviderRefusalTemporaryFailureAndMalformedSuccess() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var required = metadata(server).pushedAuthorizationRequestEndpoint(server.uri("/par"))
					.requirePushedAuthorizationRequests(true).build();
			var oauth = client(required).build();
			var oidcMetadata = OidcProviderMetadata.withIssuer(server.getBaseUri().toString())
					.authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token"))
					.jwksUri(server.uri("/keys")).pushedAuthorizationRequestEndpoint(server.uri("/par"))
					.requirePushedAuthorizationRequests(true).build();
			var oidc = OidcClient.withProviderMetadata(oidcMetadata).clientId("client").redirectUri(CALLBACK)
					.httpClient(TestTls.httpClient()).build();
			for (Supplier<AuthorizationStartResult> start : List.<Supplier<AuthorizationStartResult>>of(
					oauth::beginAuthorizationResult, oidc::beginAuthenticationResult)) {
				json(server, "/par", 400, "{\"error\":\"invalid_request\",\"error_description\":\"private-fixture-detail\"}");
				var refused = assertInstanceOf(AuthorizationStartResult.RejectedEndpoint.class, start.get());
				assertEquals(OAuthEndpointError.INVALID_REQUEST, refused.getError());
				assertEquals(400, refused.getStatus());
				assertFalse(refused.toString().contains("private-fixture-detail"));
				server.script("/par", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(429)
						.header("Content-Type", "application/json").header("Retry-After", "17").body("{}").build()));
				var unavailable = assertInstanceOf(AuthorizationStartResult.Unavailable.class, start.get());
				assertEquals(OAuthException.Reason.ENDPOINT_ERROR, unavailable.getReason());
				assertEquals(Duration.ofSeconds(17), unavailable.getRetryAfter().orElseThrow());
				json(server, "/par", 201, "{}");
				assertEquals(OAuthException.Reason.ENDPOINT_RESPONSE_MALFORMED,
						assertInstanceOf(AuthorizationStartResult.Rejected.class, start.get()).getReason());
				json(server, "/par", 201, SUCCESS);
				var ready = assertInstanceOf(AuthorizationStartResult.Prepared.class, start.get());
				assertEquals(List.of(REFERENCE), QueryParameters.parse(ready.getRedirect().getAuthorizationUri().getRawQuery())
						.getValues("request_uri"));
				assertFalse(ready.toString().contains(REFERENCE));
			}
			assertEquals(8, server.getHitCount("/par"));
		}
	}

	@Test void clockOutagesHaveTypedOutcomesForDirectDiscoveryAndPushedStarts() throws Exception {
		Clock unavailableClock = new Clock() {
			@Override public @NonNull Instant instant() { throw new DateTimeException("application clock diagnostic"); }
			@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
			@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
		};
		try (var server = TestHttpsServer.start()) {
			String issuer = server.getBaseUri().toString();
			var oauth = client(metadata(server).build()).clock(unavailableClock).build();
			var provider = OidcProviderMetadata.withIssuer(issuer).authorizationEndpoint(server.uri("/authorize"))
					.tokenEndpoint(server.uri("/token")).jwksUri(server.uri("/keys")).build();
			var oidc = OidcClient.withProviderMetadata(provider).clientId("client").redirectUri(CALLBACK).clock(unavailableClock).build();
			var discoveredOAuth = OAuthClient.withIssuer(issuer).clientId("client").redirectUri(CALLBACK)
					.clientAuthentication(ClientAuthentication.noneInstance()).clock(unavailableClock).build();
			var discoveredOidc = OidcClient.withIssuer(issuer).clientId("client").redirectUri(CALLBACK).clock(unavailableClock).build();
			for (var start : List.<Supplier<AuthorizationStartResult>>of(oauth::beginAuthorizationResult,
					oidc::beginAuthenticationResult, discoveredOAuth::beginAuthorizationResult, discoveredOidc::beginAuthenticationResult)) {
				assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE,
						assertInstanceOf(AuthorizationStartResult.Unavailable.class, start.get()).getReason());
			}
			assertTrue(server.getRequests().isEmpty());
			var failure = assertThrows(OAuthConfigurationException.class, oauth::beginAuthorization);
			assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE, failure.getReason());
			assertNull(failure.getCause());

			var par = client(metadata(server).pushedAuthorizationRequestEndpoint(server.uri("/par"))
					.requirePushedAuthorizationRequests(true).build()).clock(unavailableClock).build();
			json(server, "/par", 201, SUCCESS);
			assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE,
					assertInstanceOf(AuthorizationStartResult.Unavailable.class, par.beginAuthorizationResult()).getReason());
			json(server, "/par", 400, "{\"error\":\"invalid_request\"}");
			assertEquals(OAuthEndpointError.INVALID_REQUEST,
					assertInstanceOf(AuthorizationStartResult.RejectedEndpoint.class, par.beginAuthorizationResult()).getError());
			server.script("/par", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(429)
					.header("Content-Type", "application/json").header("Retry-After", "invalid").body("{}").build()));
			var throttled = assertInstanceOf(AuthorizationStartResult.Unavailable.class, par.beginAuthorizationResult());
			assertEquals(OAuthException.Reason.ENDPOINT_ERROR, throttled.getReason());
			assertTrue(throttled.getRetryAfter().isEmpty());
			assertEquals(3, server.getHitCount("/par"));
		}
	}

	@Test void directStartsHonorInterruptionBeforeAndDuringPreparation() {
		var observer = new OidcObserver() {
			@Override public void didBeginAuthorization(@NonNull URI endpoint) { Thread.currentThread().interrupt(); }
		};
		String issuer = "https://as.example";
		URI authorize = URI.create(issuer + "/authorize");
		URI token = URI.create(issuer + "/token");
		var oauth = OAuthClient.withAuthorizationServerMetadata(AuthorizationServerMetadata.withIssuer(issuer)
				.authorizationEndpoint(authorize).tokenEndpoint(token).build())
				.clientId("client").redirectUri(CALLBACK).clientAuthentication(ClientAuthentication.noneInstance()).observer(observer).build();
		var oidc = OidcClient.withProviderMetadata(OidcProviderMetadata.withIssuer(issuer)
				.authorizationEndpoint(authorize).tokenEndpoint(token).jwksUri(URI.create(issuer + "/keys")).build())
				.clientId("client").redirectUri(CALLBACK).observer(observer).build();
		for (var start : List.<Supplier<AuthorizationStartResult>>of(oauth::beginAuthorizationResult, oidc::beginAuthenticationResult)) {
			for (boolean interruptBeforeStart : List.of(true, false)) {
				try {
					if (interruptBeforeStart) Thread.currentThread().interrupt();
					assertEquals(OAuthException.Reason.INTERRUPTED,
							assertInstanceOf(AuthorizationStartResult.Unavailable.class, start.get()).getReason());
					assertTrue(Thread.currentThread().isInterrupted());
				} finally {
					Thread.interrupted();
				}
			}
		}
	}

	@Test void typedStartCoversDiscoveryAndKeepsProgrammerErrorsDistinct() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var options = AuthorizationRequestOptions.builder().build();
			var configured = client(metadata(server).build()).build();
			assertInstanceOf(AuthorizationStartResult.Prepared.class, configured.beginAuthorizationResult(options));
			var noCallback = OAuthClient.withAuthorizationServerMetadata(metadata(server).build()).clientId("service")
					.clientAuthentication(ClientAuthentication.noneInstance()).build();
			assertThrows(IllegalStateException.class, noCallback::beginAuthorizationResult);
			var serviceOnly = client(AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
					.tokenEndpoint(server.uri("/token")).build()).build();
			assertEquals(OAuthException.Reason.METADATA_INVALID, assertInstanceOf(AuthorizationStartResult.Rejected.class,
					serviceOnly.beginAuthorizationResult()).getReason());

			String path = "/.well-known/oauth-authorization-server";
			var discovered = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId("client")
					.clientAuthentication(ClientAuthentication.noneInstance()).redirectUri(CALLBACK).httpClient(TestTls.httpClient()).build();
			json(server, path, 503, "{}");
			var unavailable = assertInstanceOf(AuthorizationStartResult.Unavailable.class, discovered.beginAuthorizationResult());
			assertEquals(OAuthException.Reason.ENDPOINT_ERROR, unavailable.getReason());
			assertTrue(unavailable.getRetryAfter().isEmpty());
			assertEquals(1, server.getHitCount(path));
		}
	}

	@Test void malformedSuccessFailsClosedAndNoReferenceIsDereferenced() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = client(metadata(server).pushedAuthorizationRequestEndpoint(server.uri("/par")).build())
					.requirePushedAuthorizationRequests(true).build();
			for (String json : List.of("{}", "{\"request_uri\":\"/relative\",\"expires_in\":1}", "{\"request_uri\":\"urn:a b\",\"expires_in\":1}",
					"{\"request_uri\":\"urn:x\",\"request_uri\":\"urn:y\",\"expires_in\":1}", "{\"request_uri\":\"urn:x\",\"expires_in\":\"20\"}",
					"{\"request_uri\":\"urn:x\",\"expires_in\":1.5}", "{\"request_uri\":\"urn:x\",\"expires_in\":0}",
					"{\"request_uri\":\"urn:x\",\"expires_in\":1,\"error\":\"failure\"}",
					// Not an object, a reference longer than 8192 characters, or one with a character outside US-ASCII.
					"[]", "{\"request_uri\":\"urn:" + "x".repeat(8_189) + "\",\"expires_in\":1}",
					"{\"request_uri\":\"urn:\\u00e9\",\"expires_in\":1}")) {
				json(server, "/par", 201, json);
				assertEquals(OAuthException.Reason.ENDPOINT_RESPONSE_MALFORMED, assertThrows(OAuthResponseException.class, client::beginAuthorization).getReason());
			}
			json(server, "/par", 200, SUCCESS);
			assertThrows(OAuthResponseException.class, client::beginAuthorization);
			server.script("/par", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(201).header("Content-Type", "text/plain").body(SUCCESS).build()));
			assertThrows(OAuthException.class, client::beginAuthorization);
			json(server, "/par", 201, "{\"request_uri\":\"" + server.uri("/opaque?handle=abc") + "\",\"expires_in\":10}");
			client.beginAuthorization();
			assertEquals(0, server.getHitCount("/opaque"));
			assertEquals(0, server.getHitCount("/authorize"));
			var collision = metadata(server).authorizationEndpoint(server.uri("/authorize?%63lient_id=other"))
					.pushedAuthorizationRequestEndpoint(server.uri("/par")).requirePushedAuthorizationRequests(true).build();
			int pushes = server.getHitCount("/par");
			assertThrows(OAuthValidationException.class, () -> client(collision).build().beginAuthorization());
			assertEquals(pushes, server.getHitCount("/par"));
		}
	}

	@Test void providerReferenceLifetimeBeginsAfterLocalPreparation() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = client(metadata(server).pushedAuthorizationRequestEndpoint(server.uri("/par"))
					.requirePushedAuthorizationRequests(true).build()).observer(new OAuthObserver() {
						@Override public void willRequestEndpoint(@NonNull OAuthEndpoint kind, @NonNull URI uri) {
							if (kind == OAuthEndpoint.PUSHED_AUTHORIZATION) {
								try { Thread.sleep(2100); }
								catch (InterruptedException e) { Thread.currentThread().interrupt(); }
							}
						}
					}).build();
			json(server, "/par", 201, "{\"request_uri\":\"urn:example:fresh\",\"expires_in\":2}");
			assertInstanceOf(AuthorizationStartResult.Prepared.class, client.beginAuthorizationResult());
		}
	}

	@Test void aReferenceThatExpiresInTransitNeverReachesTheBrowser() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var client = client(metadata(server).pushedAuthorizationRequestEndpoint(server.uri("/par"))
					.requirePushedAuthorizationRequests(true).build()).build();
			json(server, "/par", 201, "{\"request_uri\":\"urn:example:first\",\"expires_in\":1}");
			var earlier = client.beginAuthorization();
			server.script("/par", exchange -> {
				Thread.sleep(1050);
				exchange.send(TestHttpsServer.Response.fromJson(201, "{\"request_uri\":\"urn:example:late\",\"expires_in\":1}"));
			});
			assertEquals(OAuthException.Reason.PUSHED_AUTHORIZATION_REQUEST_EXPIRED,
					assertThrows(OAuthValidationException.class, client::beginAuthorization).getReason());
			assertEquals(Duration.ZERO, earlier.getRemainingPushedRequestUriLifetime().orElseThrow());
			var pending = earlier.getPendingAuthorization();
			var sealer = TestSealers.fromFixedKey();
			var source = PendingAuthorizationSource.fromSealedForm(pending.toSealedForm(sealer, "par"), sealer, "par");
			var callback = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
					AuthorizationResponse.fromQueryStringResult("error=access_denied&state=" + pending.state())).getResponse();
			assertInstanceOf(AuthorizationCompletionResult.Denied.class, client.completeAuthorizationResult(callback, source, CALLBACK));
		}
	}

	@Test void metadataEnforcesTheOutboundPolicyOnThePushedEndpoint() {
		var remote = AuthorizationServerMetadata.withIssuer("https://as.example").authorizationEndpoint(URI.create("https://as.example/authorize"))
				.tokenEndpoint(URI.create("https://as.example/token")).pushedAuthorizationRequestEndpoint(URI.create("https://127.0.0.1/par")).build();
		assertThrows(IllegalArgumentException.class, () -> client(remote)
				.outboundUriPolicy(OutboundUriPolicy.publicAddressesOnlyInstance()).build());
	}

	@Test void clientAssertionUsesTheSameRegistrationAsTheTokenEndpoint() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var metadata = metadata(server).pushedAuthorizationRequestEndpoint(server.uri("/par"))
					.tokenEndpointAuthMethodsSupported(Set.of("private_key_jwt")).requirePushedAuthorizationRequests(true).build();
			var fixture = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
			var key = ClientAssertionSigningKey.withSigner(JwsSigner.fromRsaKeyPair(fixture.getPrivateKey(),
					fixture.getPublicKey(), JwsAlgorithm.PS256)).keyId("fixture").build();
			json(server, "/par", 201, SUCCESS);
			var redirect = client(metadata).clientAuthentication(ClientAuthentication.fromPrivateKeyJwt(budget -> key)).build().beginAuthorization();
			var form = QueryParameters.parse(server.getRequests("/par").get(0).getBodyAsString());
			assertEquals(List.of("client"), form.getValues("client_id"));
			assertEquals(List.of("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"), form.getValues("client_assertion_type"));
			String[] parts = form.getValues("client_assertion").get(0).split("\\.", -1);
			assertEquals(3, parts.length);
			JsonObject header = (JsonObject) JsonCodec.parse(Base64.getUrlDecoder().decode(parts[0]), JsonLimits.protocolDocument(4096));
			JsonObject claims = (JsonObject) JsonCodec.parse(Base64.getUrlDecoder().decode(parts[1]), JsonLimits.protocolDocument(4096));
			assertEquals("client-authentication+jwt", ((JsonString) header.find("typ").orElseThrow()).getValue());
			assertEquals(server.getBaseUri().toString(), ((JsonString) claims.find("aud").orElseThrow()).getValue());
			assertEquals(Set.of("client_id", "request_uri"), QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValuesByName().keySet());
		}
	}

	private static AuthorizationServerMetadata.@NonNull Builder metadata(@NonNull TestHttpsServer server) {
		return AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString()).authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token"));
	}
	private static OAuthClient.@NonNull Builder client(@NonNull AuthorizationServerMetadata metadata) {
		return OAuthClient.withAuthorizationServerMetadata(metadata).clientId("client").redirectUri(CALLBACK)
				.clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient());
	}
	private static void json(@NonNull TestHttpsServer server, @NonNull String path, int status, @NonNull String json) {
		server.script(path, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(status, json)));
	}
}
