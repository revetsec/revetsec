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
import com.revetsec.OutboundUriPolicy;
import com.revetsec.internal.http.*;
import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.oauth.*;
import com.revetsec.jose.*;
import com.revetsec.testing.*;
import com.revetsec.json.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.DynamicTest;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;
import static com.revetsec.testing.OAuthFailureAssertions.assertIndependentFailure;

final class OidcDiscoveryTests {
	private static final URI CALLBACK = URI.create("https://rp.example/callback");
	private static final Instant NOW = Instant.parse("2026-09-29T12:00:00Z");
	private static final String PATH = "/tenant/.well-known/openid-configuration";
	private static final String CLIENT = "client";
	@Test
	void pathIssuerPreservesExactSlashAndCachesOnlyOidcDocument() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String issuer = issuer(server); script(server, fields(server), "max-age=60");
			OidcClient client = builder(server, RewindableClock.fromInstant(NOW)).build();
			assertTrue(server.getRequests().isEmpty());
			AuthorizationRedirect first = client.beginAuthentication(); client.beginAuthentication();
			assertEquals(issuer, first.getPendingAuthorization().getIssuer());
			assertEquals(1, server.getRequests().size()); assertEquals(PATH, server.getRequests().get(0).getPath());
			assertEquals(URI.create("https://issuer.example/tenant/.well-known/openid-configuration"),
					OidcProviderCache.discoveryUri(URI.create("https://issuer.example/tenant/")));
			assertEquals(URI.create("https://issuer.example/%74enant/.well-known/openid-configuration"),
					OidcProviderCache.discoveryUri(URI.create("https://issuer.example/%74enant")));
		}
	}
	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> providerHostedSignupCompletesWithDiscoveredPrompts() {
		return Stream.of(false, true).map(pushed -> DynamicTest.dynamicTest(pushed ? "PAR with stored state" : "Direct with sealed state", () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				Map<String, String> metadata = fields(server);
				metadata.put("prompt_values_supported", "[\"login\",\"create\",\"consent\"]");
				if (pushed) {
					metadata.put("pushed_authorization_request_endpoint", JsonText.string(server.uri("/par").toString()));
					metadata.put("require_pushed_authorization_requests", "true");
					server.script("/par", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(201,
							"{\"request_uri\":\"urn:signup:123\",\"expires_in\":120}")));
				}
				script(server, metadata, "max-age=60");
				Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
				OidcClient client = builder(server, clock).build();
				String prompt = pushed ? "create consent" : "create";
				AuthorizationRedirect redirect = assertInstanceOf(AuthorizationStartResult.Prepared.class,
						client.beginAuthenticationResult(OidcAuthenticationOptions.builder().prompt(prompt).build())).getRedirect();
				QueryParameters query = QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery());
				PendingAuthorizationSource source;
				if (pushed) {
					assertEquals(Set.of("client_id", "request_uri"), query.getValuesByName().keySet());
					query = QueryParameters.parse(server.getRequests("/par").get(0).getBodyAsString());
					var store = InMemoryPendingAuthorizationStore.builder().clock(clock).build();
					var binding = com.revetsec.BrowserBinding.fresh();
					assertEquals(PendingAuthorizationSaveResult.SAVED, redirect.getPendingAuthorization().saveToResult(store, binding));
					source = PendingAuthorizationSource.fromStore(store, binding);
				} else {
					source = source(redirect, clock);
				}
				assertEquals(List.of(prompt), query.getValues("prompt"));
				String compact = token(issuer(server), query.getValues("nonce").get(0), NOW);
				server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
						"{\"access_token\":\"test-only-access\",\"token_type\":\"Bearer\",\"id_token\":" + JsonText.string(compact) + "}")));
				var callback = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class,
						AuthorizationResponse.fromQueryStringResult("code=signup&state=" + query.getValues("state").get(0))).getResponse();
				var auth = assertInstanceOf(OidcAuthenticationResult.Succeeded.class,
						client.completeAuthenticationResult(callback, source, CALLBACK)).getAuthentication();
				assertEquals("subject", auth.getSubject());
				assertEquals(1, server.getHitCount("/token"));
			}
		}));
	}

	@Test void onlySignupRequiresPromptAdvertisementBeforeProviderContact() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			var metadata = OidcProviderMetadata.withIssuer(issuer(server)).authorizationEndpoint(server.uri("/authorize"))
					.tokenEndpoint(server.uri("/token")).jwksUri(server.uri("/jwks")).pushedAuthorizationRequestEndpoint(server.uri("/par"));
			var names = new HashSet<>(Set.of("create", "future"));
			var initial = metadata.promptValuesSupported(names).build();
			names.remove("create");
			assertEquals(Set.of("create", "future"), initial.getPromptValuesSupported().orElseThrow());
			assertTrue(metadata.promptValuesSupported(null).build().getPromptValuesSupported().isEmpty());
			for (var advertisement : List.of(metadata.build(), metadata.promptValuesSupported(Set.of()).build(),
					metadata.promptValuesSupported(Set.of("login")).build())) {
				OidcClient client = OidcClient.withProviderMetadata(advertisement).clientId(CLIENT).redirectUri(CALLBACK)
						.requirePushedAuthorizationRequests(true).httpClient(TestTls.httpClient()).build();
				var signup = OidcAuthenticationOptions.builder().prompt("create").build();
				assertEquals(OAuthException.Reason.PROMPT_UNSUPPORTED, assertInstanceOf(AuthorizationStartResult.Rejected.class,
						client.beginAuthenticationResult(signup)).getReason());
			}
			OidcClient client = OidcClient.withProviderMetadata(initial).clientId(CLIENT).redirectUri(CALLBACK).build();
			assertEquals(OAuthException.Reason.PROMPT_UNSUPPORTED, assertThrows(OAuthValidationException.class,
					() -> client.beginAuthentication(OidcAuthenticationOptions.builder().prompt("create consent").build())).getReason());
			assertEquals(List.of("login consent"), QueryParameters.parse(client.beginAuthentication(
					OidcAuthenticationOptions.builder().prompt("login consent").build()).getAuthorizationUri().getRawQuery()).getValues("prompt"));
			assertThrows(IllegalArgumentException.class, () -> OidcAuthenticationOptions.builder().prompt("none create"));
			assertThrows(IllegalArgumentException.class, () -> OidcAuthenticationOptions.builder().prompt("create create"));
			assertEquals(0, server.getHitCount("/par"));
		}
	}

	@Test void promptAdvertisementPreservesPresenceAndUnknownNamesAndChecksTheWireShape() {
		Map<String, String> document = publicFields();
		String issuer = "https://issuer.example";
		for (String invalid : List.of("null", "\"create\"", "[42]", "[\"\"]", "[\"create create\"]", "[\"create\",\"create\"]")) {
			document.put("prompt_values_supported", invalid);
			assertTrue(assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class,
					OidcProviderMetadata.fromJsonResult(issuer, json(document))).getMetadata().getPromptValuesSupported().isEmpty());
		}
		document.put("prompt_values_supported", "[]");
		assertEquals(Optional.of(Set.of()), assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class,
				OidcProviderMetadata.fromJsonResult(issuer, json(document))).getMetadata().getPromptValuesSupported());
		document.put("prompt_values_supported", "[\"create\",\"future\"]");
		assertEquals(Optional.of(Set.of("create", "future")), assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class,
				OidcProviderMetadata.fromJsonResult(issuer, json(document))).getMetadata().getPromptValuesSupported());
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> rejectsMissingMistypedDuplicateAndMalformedRequiredMembers() {
		List<Consumer<Map<String,String>>> changes = new ArrayList<>();
		for (String name : List.of("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "subject_types_supported", "id_token_signing_alg_values_supported", "response_types_supported")) {
			changes.add(map -> map.remove(name)); changes.add(map -> map.put(name, "null"));
		}
		changes.add(map -> map.put("subject_types_supported", "[]"));
		changes.add(map -> map.put("subject_types_supported", "[\"private\"]"));
		changes.add(map -> map.put("subject_types_supported", "[\"public\",\"public\"]"));
		changes.add(map -> map.put("id_token_signing_alg_values_supported", "[123]"));
		changes.add(map -> map.put("id_token_signing_alg_values_supported", "[]"));
		changes.add(map -> map.put("id_token_signing_alg_values_supported", "\"RS256\""));
		changes.add(map -> map.put("id_token_signing_alg_values_supported", "[\"\"]"));
		changes.add(map -> map.put("response_types_supported", "[\"id_token\"]"));
		changes.add(map -> map.put("response_types_supported", "[\"code\",\"code\"]"));
		changes.add(map -> map.put("userinfo_endpoint", "123"));
		changes.add(map -> map.put("jwks_uri", "\"https://bad host\""));
		return java.util.stream.IntStream.range(0, changes.size()).mapToObj(index -> DynamicTest.dynamicTest("malformed " + index, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				Map<String,String> map = fields(server); changes.get(index).accept(map); script(server, map, "max-age=60");
				OAuthResponseException failure = assertThrows(OAuthResponseException.class, () -> builder(server, Clock.systemUTC()).build().beginAuthentication());
				assertEquals(OAuthException.Reason.DOCUMENT_MALFORMED, failure.getReason()); assertNull(failure.getCause());
				assertEquals(1, server.getRequests().size());
			}
		}));
	}
	@Test
	void parserKeepsDiscoveryProvenanceAndUnknownFieldsWithoutBroadeningPolicy() {
		Map<String,String> fields = publicFields(); fields.put("future_extension", "{\"future\":true}");
		fields.put("id_token_signing_alg_values_supported", "[\"RS256\",\"FUTURE-ALG\",\"none\",\"HS256\"]");
		OidcProviderMetadata metadata = assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class, OidcProviderMetadata.fromJsonResult("https://issuer.example", json(fields))).getMetadata();
		assertEquals(Set.of("RS256", "FUTURE-ALG", "none", "HS256"), metadata.getIdTokenSigningAlgValuesSupported());
		assertTrue(metadata.oauthMetadata().isRemotelyDiscovered());
		assertEquals(Set.of("public"), metadata.getSubjectTypesSupported());
		for (Set<String> values : List.of(metadata.getSubjectTypesSupported(), metadata.getIdTokenSigningAlgValuesSupported(), metadata.getResponseTypesSupported()))
			assertThrows(UnsupportedOperationException.class, () -> values.add("unexpected"));
		assertInstanceOf(OidcProviderMetadataParseResult.Rejected.class, OidcProviderMetadata.fromJsonResult("https://issuer.example", "{\"issuer\":\"https://issuer.example\",\"issuer\":\"https://issuer.example\"}"));
		assertEquals(OAuthException.Reason.ISSUER_MISMATCH, assertInstanceOf(OidcProviderMetadataParseResult.Rejected.class, OidcProviderMetadata.fromJsonResult("https://issuer.example/", json(fields))).getReason());
	}
	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> metadataEndpointsResetToUnsetDefaults() {
		return Stream.of("authorization", "token", "revocation").map(endpoint -> DynamicTest.dynamicTest(endpoint, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				OidcProviderMetadata.Builder builder = OidcProviderMetadata.withIssuer(issuer(server))
						.authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token"))
						.revocationEndpoint(server.uri("/revoke")).jwksUri(server.uri("/jwks"));
				OidcProviderMetadata initial = builder.build();
				assertEquals(server.uri("/authorize"), initial.oauthMetadata().getAuthorizationEndpoint());
				assertEquals(server.uri("/token"), initial.oauthMetadata().getTokenEndpoint());
				assertEquals(Optional.of(server.uri("/revoke")), initial.oauthMetadata().getRevocationEndpoint());
				switch (endpoint) {
					case "authorization" -> assertSame(builder, builder.authorizationEndpoint(null));
					case "token" -> assertSame(builder, builder.tokenEndpoint(null));
					case "revocation" -> assertSame(builder, builder.revocationEndpoint(null));
					default -> throw new AssertionError(endpoint);
				}
				if (endpoint.equals("revocation")) assertTrue(builder.build().oauthMetadata().getRevocationEndpoint().isEmpty());
				else assertThrows(IllegalStateException.class, builder::build);
				assertTrue(server.getRequests().isEmpty());
			}
		}));
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> explicitProviderCapabilitiesRejectIncompleteOrEmptySecurityConfiguration() {
		Map<String, java.util.function.Function<OidcProviderMetadata.Builder, OidcProviderMetadata.Builder>> invalid = new LinkedHashMap<>();
		invalid.put("missing JWKS URI", builder -> builder.jwksUri(null));
		invalid.put("empty subject types", builder -> builder.subjectTypesSupported(Set.of()));
		invalid.put("unknown subject type", builder -> builder.subjectTypesSupported(Set.of("future-subject")));
		invalid.put("empty ID token algorithms", builder -> builder.idTokenSigningAlgValuesSupported(Set.of()));
		invalid.put("blank ID token algorithm", builder -> builder.idTokenSigningAlgValuesSupported(Set.of("")));
		invalid.put("empty response types", builder -> builder.responseTypesSupported(Set.of()));
		invalid.put("blank response type", builder -> builder.responseTypesSupported(Set.of("")));
		invalid.put("empty UserInfo algorithms", builder -> builder.userInfoSigningAlgValuesSupported(Set.of()));
		invalid.put("blank UserInfo algorithm", builder -> builder.userInfoSigningAlgValuesSupported(Set.of("")));
		return invalid.entrySet().stream().map(test -> DynamicTest.dynamicTest(test.getKey(), () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				OidcProviderMetadata.Builder builder = OidcProviderMetadata.withIssuer(issuer(server))
						.authorizationEndpoint(server.uri("/authorize")).tokenEndpoint(server.uri("/token"))
						.jwksUri(server.uri("/jwks"));
				if (test.getKey().equals("missing JWKS URI"))
					assertThrows(IllegalStateException.class, () -> test.getValue().apply(builder).build());
				else assertThrows(IllegalArgumentException.class, () -> test.getValue().apply(builder).build());
				assertTrue(server.getRequests().isEmpty());
			}
		}));
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> validatesEveryKnownEndpointEvenWithInjectedKeys() {
		return Stream.of("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "revocation_endpoint")
				.map(name -> DynamicTest.dynamicTest(name, () -> {
					try (TestHttpsServer server = TestHttpsServer.start()) {
						Map<String,String> map = fields(server); map.put(name, JsonText.string("http://169.254.169.254/private?credential=SENTINEL")); script(server, map, "max-age=60");
						OAuthValidationException failure = assertThrows(OAuthValidationException.class, () -> builder(server, Clock.systemUTC()).jwksSource(keys()).build().beginAuthentication());
						assertEquals(OAuthException.Reason.METADATA_INVALID, failure.getReason()); assertFalse(failure.toString().contains("SENTINEL"));
						assertNull(failure.getCause()); assertEquals(1, server.getRequests().size());
					}
				}));
	}
	// Discovery section 3 requires RS256 in the list, but some providers advertise only the algorithm they use. The
	// client's allowlist decides: a configured algorithm that the provider advertises works, and neither the default nor
	// the provider's other algorithms are added to it.
	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> aProviderThatDoesNotAdvertiseRs256WorksWithAnotherConfiguredAlgorithm() {
		Map<String, TestJwk.Fixture> keys = Map.of("RS512", TestJwk.Fixture.IDP_SIGNING_RSA_2048, "ES256", TestJwk.Fixture.IDP_SIGNING_EC_P256,
				"ES384", TestJwk.Fixture.IDP_SIGNING_EC_P384);
		return Stream.of("RS512", "ES256", "ES384").map(name -> DynamicTest.dynamicTest(name, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				TestJwk.Fixture key = Objects.requireNonNull(keys.get(name));
				Map<String, String> map = fields(server); map.put("id_token_signing_alg_values_supported", JsonText.stringArray(List.of(name, name)));
				script(server, map, "max-age=60");
				JwksSource source = StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class,
						Jwks.fromJsonResult(TestJwk.withFixture(key).kid("key").alg(name).toKeySetJson())).getJwks());
				OidcClient client = builder(server, Clock.fixed(NOW, ZoneOffset.UTC)).jwksSource(source)
						.idTokenSigningAlgorithms(Set.of(JwsAlgorithm.valueOf(name), JwsAlgorithm.PS256)).build();
				AuthorizationRedirect redirect = client.beginAuthentication();
				for (boolean advertised : List.of(false, true)) {
					String idToken = advertised ? token(TestJws.Algorithm.valueOf(name), key, issuer(server), nonce(redirect), NOW)
							: token(issuer(server), nonce(redirect), NOW);
					server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
							"{\"access_token\":\"TEST-ONLY-access\",\"token_type\":\"Bearer\",\"id_token\":" + JsonText.string(idToken) + "}")));
					OidcAuthenticationResult result = client.completeAuthenticationResult(callback(redirect), source(redirect, Clock.fixed(NOW, ZoneOffset.UTC)), CALLBACK);
					if (advertised) assertEquals("subject", assertInstanceOf(OidcAuthenticationResult.Succeeded.class, result).getAuthentication().getSubject());
					else assertEquals(OidcValidationException.Reason.ALGORITHM_NOT_ALLOWED,
							assertInstanceOf(OidcAuthenticationResult.RejectedIdToken.class, result).getReason());
				}
			}
		}));
	}
	@Test
	void noConfiguredAlgorithmAdvertisedIsReportedAsThatMismatch() throws Exception {
		String message = "The provider does not advertise any of the client's configured ID-token signing algorithms.";
		for (Map.Entry<String, Set<JwsAlgorithm>> test : List.of(Map.entry("[\"RS256\"]", Set.of(JwsAlgorithm.ES256)),
				Map.entry("[\"ES256\",\"none\",\"HS256\",\"FUTURE-ALG\"]", Set.of(JwsAlgorithm.RS256)))) {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				Map<String, String> map = fields(server); map.put("id_token_signing_alg_values_supported", test.getKey());
				script(server, map, "max-age=60");
				OidcClient client = builder(server, Clock.systemUTC()).idTokenSigningAlgorithms(test.getValue()).build();
				OAuthValidationException failure = assertThrows(OAuthValidationException.class, client::beginAuthentication);
				assertEquals(OAuthException.Reason.ID_TOKEN_ALGORITHM_UNSUPPORTED, failure.getReason());
				assertEquals(message, failure.getMessage()); assertNull(failure.getCause());
				assertEquals(OAuthException.Reason.ID_TOKEN_ALGORITHM_UNSUPPORTED, assertThrows(OAuthValidationException.class, client::warmUp).getReason());
				OidcProviderMetadata explicit = assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class,
						OidcProviderMetadata.fromJsonResult(issuer(server), json(map))).getMetadata();
				assertEquals(message, assertThrows(IllegalArgumentException.class, () -> OidcClient.withProviderMetadata(explicit).clientId(CLIENT)
						.redirectUri(CALLBACK).idTokenSigningAlgorithms(test.getValue()).build()).getMessage());
				assertEquals(List.of(PATH), server.getRequests().stream().map(request -> request.getUri().getPath()).distinct().toList());
			}
		}
	}
	@Test
	void repeatedAlgorithmNamesAndAnEmptyUserInfoListAreTolerated() {
		Map<String, String> fields = publicFields();
		fields.put("id_token_signing_alg_values_supported", "[\"RS256\",\"ES512\",\"ES512\"]");
		fields.put("userinfo_signing_alg_values_supported", "[\"ES512\",\"ES512\"]");
		fields.put("token_endpoint_auth_signing_alg_values_supported", "[\"ES512\",\"ES512\"]");
		OidcProviderMetadata metadata = assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class,
				OidcProviderMetadata.fromJsonResult("https://issuer.example", json(fields))).getMetadata();
		assertEquals(Set.of("RS256", "ES512"), metadata.getIdTokenSigningAlgValuesSupported());
		assertEquals(Optional.of(Set.of("ES512")), metadata.getUserInfoSigningAlgValuesSupported());
		assertEquals(Optional.of(Set.of("ES512")), metadata.getTokenEndpointAuthSigningAlgValuesSupported());
		fields.put("userinfo_signing_alg_values_supported", "[]");
		assertEquals(Optional.empty(), assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class,
				OidcProviderMetadata.fromJsonResult("https://issuer.example", json(fields))).getMetadata().getUserInfoSigningAlgValuesSupported());
	}
	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> noFallbackAndNoRedirectFollowing() {
		return Stream.of(404,405,410,302).map(status -> DynamicTest.dynamicTest("status " + status, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				server.script(PATH, TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(status).header("Location", server.uri("/target").toString()).build()));
				OidcClient client = builder(server, Clock.systemUTC()).build();
				OAuthException failure = assertThrows(OAuthException.class, client::beginAuthentication);
				assertEquals(status == 302 ? OAuthException.Reason.REDIRECT_NOT_FOLLOWED : OAuthException.Reason.ENDPOINT_ERROR, failure.getReason());
				assertEquals(1, server.getRequests().size()); assertEquals(0, server.getHitCount("/target"));
			}
		}));
	}
	@Test
	void badLocalCallbacksAndWrongFlowRejectBeforeAnyDiscovery() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW);
			OidcClient explicit = OidcClient.withProviderMetadata(assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class, OidcProviderMetadata.fromJsonResult(issuer(server), json(fields(server)))).getMetadata())
					.clientId(CLIENT).redirectUri(CALLBACK).clock(clock).httpClient(TestTls.httpClient()).build();
			AuthorizationRedirect redirect = explicit.beginAuthentication(); OidcClient lazy = builder(server, clock).build();
			PendingAuthorizationSource source = source(redirect, clock);
			assertEquals(OAuthException.Reason.CALLBACK_URI_MISMATCH, assertInstanceOf(OidcAuthenticationResult.RejectedAuthorization.class, lazy.completeAuthenticationResult(callback(redirect), source, URI.create("https://rp.example/other"))).getReason());
			assertEquals(OAuthException.Reason.STATE_MISMATCH, assertInstanceOf(OidcAuthenticationResult.RejectedAuthorization.class, lazy.completeAuthenticationResult(assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("code=test&state=wrong")).getResponse(), source, CALLBACK)).getReason());
			assertEquals(OAuthException.Reason.ISSUER_MISMATCH, assertInstanceOf(OidcAuthenticationResult.RejectedAuthorization.class, lazy.completeAuthenticationResult(assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult(query(redirect) + "&iss=https%3A%2F%2Fother.example")).getResponse(), source, CALLBACK)).getReason());
			AuthorizationRedirect oauth = OAuthClient.withAuthorizationServerMetadata(assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class, OidcProviderMetadata.fromJsonResult(issuer(server), json(fields(server)))).getMetadata().oauthMetadata())
					.clientId(CLIENT).clientAuthentication(ClientAuthentication.noneInstance()).redirectUri(CALLBACK).clock(clock).httpClient(TestTls.httpClient()).build().beginAuthorization();
			assertEquals(OAuthException.Reason.PENDING_AUTHORIZATION_INVALID, assertInstanceOf(OidcAuthenticationResult.RejectedAuthorization.class, lazy.completeAuthenticationResult(callback(oauth), source(oauth,clock), CALLBACK)).getReason());
			assertTrue(server.getRequests().isEmpty());
		}
	}
	@Test
	void deviceAuthenticationUsesOidcDiscoveryAndRejectsDeviceEndpointDriftBeforeTokenSubmission() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var clock = RewindableClock.fromInstant(NOW);
			var metadata = fields(server);
			metadata.put("device_authorization_endpoint", JsonText.string(server.uri("/device").toString()));
			script(server, metadata, "max-age=30");
			server.script("/device", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
					"{\"device_code\":\"fixture-device-code\",\"user_code\":\"FIXTURE-CODE\",\"interval\":1,\"expires_in\":90,\"verification_uri\":" + JsonText.string(server.uri("/verify").toString()) + "}")));
			var client = shortTtl(builder(server, clock)).enableDeviceAuthentication(true).build();
			var grant = assertInstanceOf(OidcDeviceAuthenticationStartResult.Started.class, client.beginDeviceAuthenticationResult()).getDeviceAuthentication();
			assertEquals(1, server.getHitCount(PATH));
			assertEquals(1, server.getHitCount("/device"));
			var wait = assertInstanceOf(OidcDevicePollResult.Retryable.class, grant.pollResult()).getRetryAfter();
			clock.advance(Duration.ofSeconds(31));
			metadata.put("device_authorization_endpoint", JsonText.string(server.uri("/changed-device").toString()));
			script(server, metadata, "max-age=30");
			java.util.concurrent.TimeUnit.NANOSECONDS.sleep(wait.toNanos());
			assertEquals(OAuthException.Reason.METADATA_ENDPOINT_DRIFT, assertThrows(OAuthValidationException.class, grant::pollResult).getReason());
			assertInstanceOf(OidcDevicePollResult.Closed.class, grant.pollResult());
			assertEquals(2, server.getHitCount(PATH));
			assertEquals(0, server.getHitCount("/token"));
		}
	}

	@Test
	void expiredMetadataDriftPreventsTokenPost() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW); script(server, fields(server), "max-age=30");
			OidcClient client = shortTtl(builder(server, clock)).build(); AuthorizationRedirect redirect = client.beginAuthentication();
			clock.advance(Duration.ofSeconds(31)); Map<String,String> changed = fields(server); changed.put("token_endpoint", JsonText.string(server.uri("/new-token").toString())); script(server, changed, "max-age=30");
			assertEquals(OAuthException.Reason.METADATA_ENDPOINT_DRIFT, assertThrows(OAuthValidationException.class,
					() -> client.completeAuthenticationResult(callback(redirect), source(redirect,clock), CALLBACK)).getReason());
			assertEquals(2, server.getRequests().size()); assertEquals(0, server.getHitCount("/token")); assertEquals(0, server.getHitCount("/new-token"));
		}
	}
	@Test
	void lazyAuthenticationWarmupAndJwksUriRotationUseCurrentProvider() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW); script(server, fields(server), "max-age=30");
			server.script("/jwks", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJwks(keyJson())));
			OidcClient client = shortTtl(builder(server,clock)).jwksSource(null).build(); client.warmUp(); client.warmUp();
			assertEquals(1,server.getHitCount(PATH)); assertEquals(1, server.getHitCount("/jwks"));
			AuthorizationRedirect redirect = client.beginAuthentication(); String token = token(issuer(server), nonce(redirect), clock.instant());
			server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJson(200,
					"{\"access_token\":\"test-only-access\",\"token_type\":\"Bearer\",\"id_token\":" + JsonText.string(token) + "}")));
			assertEquals("subject", assertInstanceOf(OidcAuthenticationResult.Succeeded.class, client.completeAuthenticationResult(callback(redirect), source(redirect,clock), CALLBACK)).getAuthentication().getSubject());
			clock.advance(Duration.ofSeconds(31)); Map<String,String> changed = fields(server); changed.put("jwks_uri", JsonText.string(server.uri("/new-jwks").toString())); script(server,changed,"max-age=30");
			server.script("/new-jwks", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJwks(keyJson())));
			client.warmUp(); assertEquals(2,server.getHitCount(PATH)); assertEquals(1, server.getHitCount("/new-jwks")); assertEquals(1,server.getHitCount("/jwks"));
		}
	}
	@Test
	void monotonicDeadlineExpiresMetadataWithAFrozenWallClock() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW);
			AtomicLong nanos = new AtomicLong(Long.MAX_VALUE - Duration.ofSeconds(30).toNanos());
			script(server, fields(server), "max-age=3600");
			var cache = cache(server, clock, nanos);
			var first = cache.get(deadline());

			nanos.addAndGet(Duration.ofSeconds(60).toNanos() - 1);
			assertSame(first, cache.get(deadline()));
			assertEquals(1, server.getHitCount(PATH));
			nanos.incrementAndGet();
			assertNotSame(first, cache.get(deadline()));
			assertEquals(2, server.getHitCount(PATH));
		}
	}

	@Test
	void cacheHonorsFreshnessBoundsRollbackAndNeverServesStaleAtZeroStaleness() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW); AtomicLong nanos = new AtomicLong();
			script(server,fields(server),"max-age=1"); OidcProviderCache<OidcProviderMetadata> cache = cache(server,clock,nanos);
			OidcProviderMetadata first = cache.get(deadline()); clock.advance(Duration.ofSeconds(20)); assertSame(first,cache.get(deadline()));
			clock.rewind(Duration.ofSeconds(1)); assertNotSame(first, cache.get(deadline())); assertEquals(2,server.getHitCount(PATH));
			nanos.addAndGet(Duration.ofSeconds(31).toNanos()); clock.advance(Duration.ofSeconds(61));
			server.script(PATH,TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromRetryAfter(503,"1")));
			assertThrows(OAuthErrorResponseException.class, () -> cache.get(deadline()));
			clock.rewind(Duration.ofSeconds(40)); assertThrows(OAuthErrorResponseException.class, () -> cache.get(deadline()));
			assertEquals(3,server.getHitCount(PATH));
		}
	}
	@Test
	void twoFlightCeilingAndFailureBackoffUseMonotonicTime() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW); AtomicLong nanos = new AtomicLong(); script(server,fields(server),"max-age=60");
			OidcProviderCache<OidcProviderMetadata> cache = cache(server,clock,nanos); cache.get(deadline()); clock.advance(Duration.ofSeconds(61)); cache.get(deadline());
			clock.advance(Duration.ofSeconds(61)); assertEquals(OAuthException.Reason.ATTEMPT_LIMIT, assertThrows(OAuthTransportException.class, () -> cache.get(deadline())).getReason());
			nanos.addAndGet(Duration.ofSeconds(31).toNanos()); server.script(PATH,TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromRetryAfter(503,"9999999999999999999999")));
			OAuthException failure = assertThrows(OAuthException.class, () -> cache.get(deadline()));
			assertIndependentFailure(failure,assertThrows(OAuthException.class, () -> cache.get(deadline())));
			assertEquals(3, server.getHitCount(PATH));
		}
	}
	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> discoveryClockOutagePreservesRecoveryAndHttpErrors() {
		return Stream.of(false, true).flatMap(oidc -> Stream.of(200, 503).map(status ->
				DynamicTest.dynamicTest((oidc ? "OIDC " : "OAuth ") + status, () -> {
					try (var server = TestHttpsServer.start()) {
						var offline = new AtomicBoolean();
						Clock clock = new Clock() {
							@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
							@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
							@Override public @NonNull Instant instant() {
								if (offline.get()) throw new IllegalStateException("fixture clock unavailable");
								return NOW;
							}
						};
						String path;
						Runnable discover;
						if (oidc) {
							path = PATH;
							var cache = cache(server, clock, new AtomicLong());
							discover = () -> cache.get(deadline());
						} else {
							path = "/.well-known/oauth-authorization-server/tenant";
							var client = OAuthClient.withIssuer(issuer(server)).clientId("terminal")
									.clientAuthentication(ClientAuthentication.noneInstance()).clock(clock).httpClient(TestTls.httpClient()).build();
							discover = client::warmUp;
						}
						var success = TestHttpsServer.Response.fromJson(200, json(fields(server)));
						var response = status == 200 ? success : TestHttpsServer.Response.fromRetryAfter(503, "Tue, 29 Sep 2026 12:00:45 GMT");
						server.script(path, exchange -> { offline.set(true); exchange.send(response); });
						var failure = assertThrows(OAuthException.class, discover::run);
						offline.set(false);
						server.script(path, TestHttpsServer.Script.fromResponse(success));
						if (status == 200) {
							assertEquals(OAuthException.Reason.CLOCK_UNAVAILABLE, failure.getReason());
							discover.run();
							assertEquals(2, server.getHitCount(path));
						} else {
							var received = assertInstanceOf(OAuthErrorResponseException.class, failure);
							assertEquals(503, received.getStatus());
							assertTrue(received.getRetryAfter().isEmpty());
							assertIndependentFailure(received, assertThrows(OAuthErrorResponseException.class, discover::run));
							assertEquals(1, server.getHitCount(path));
						}
					}
				})));
	}

	@Test
	void interruptedDiscoveryLeaderLetsItsWaiterElectANewLeader() throws Exception {
		try (var server = TestHttpsServer.start()) {
			var held = TestHttpsServer.HeldScript.fromResponse(TestHttpsServer.Response.fromJson(200, json(fields(server))));
			server.script(PATH, held);
			var cache = cache(server, Clock.fixed(NOW, ZoneOffset.UTC), new AtomicLong());
			var leader = new FutureTask<>(() -> assertThrows(OAuthTransportException.class, () -> cache.get(deadline())).getReason());
			var thread = new Thread(leader);
			var pool = Executors.newSingleThreadExecutor();
			try {
				thread.start();
				assertTrue(held.awaitHeldCount(1, Duration.ofSeconds(5)));
				var waiter = pool.submit(() -> cache.get(deadline()));
				assertTrue(cache.awaitWaitersForTests(1, Duration.ofSeconds(5)));
				script(server, fields(server), "max-age=60");
				thread.interrupt();
				assertEquals(OAuthException.Reason.INTERRUPTED, leader.get(5, TimeUnit.SECONDS));
				assertSame(waiter.get(5, TimeUnit.SECONDS), cache.get(deadline()));
				assertEquals(2, server.getHitCount(PATH));
			} finally {
				held.release(); thread.interrupt(); thread.join(5000);
				pool.shutdownNow(); assertTrue(pool.awaitTermination(5, TimeUnit.SECONDS));
			}
		}
	}

	@Test
	void retryAfterIsBoundedAndExponentialBackoffPreventsImmediateRetries() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			RewindableClock clock = RewindableClock.fromInstant(NOW); AtomicLong nanos = new AtomicLong();
			server.script(PATH,TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromRetryAfter(503,"99999")));
			OidcProviderCache<OidcProviderMetadata> cache = cache(server,clock,nanos); OAuthException first = assertThrows(OAuthException.class, () -> cache.get(deadline()));
			nanos.addAndGet(Duration.ofMinutes(9).toNanos());
			var cached = assertThrows(OAuthErrorResponseException.class, () -> cache.get(deadline()));
			assertNotSame(first, cached);
			assertEquals(503, cached.getStatus());
			assertEquals(Duration.ofSeconds(99_999).minusMinutes(9), cached.getRetryAfter().orElseThrow());
			nanos.addAndGet(Duration.ofMinutes(1).toNanos()); server.script(PATH,TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromStatus(503)));
			OAuthException second = assertThrows(OAuthException.class, () -> cache.get(deadline()));
			nanos.addAndGet(Duration.ofSeconds(59).toNanos()); assertIndependentFailure(second,assertThrows(OAuthException.class, () -> cache.get(deadline())));
			nanos.addAndGet(Duration.ofSeconds(1).toNanos()); assertThrows(OAuthException.class, () -> cache.get(deadline())); assertEquals(3,server.getHitCount(PATH));
		}
	}
	@Test
	void concurrentDiscoveryIsSingleFlightAndWaiterInterruptionDoesNotCancelLeader() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestHttpsServer.HeldScript held = TestHttpsServer.HeldScript.fromResponse(TestHttpsServer.Response.fromJson(200,json(fields(server)))); server.script(PATH,held);
			OidcProviderCache<OidcProviderMetadata> cache = cache(server,RewindableClock.fromInstant(NOW),new AtomicLong()); ExecutorService pool = Executors.newFixedThreadPool(4);
			try {
				Future<OidcProviderMetadata> leader = pool.submit(() -> cache.get(deadline())); assertTrue(held.awaitHeldCount(1,Duration.ofSeconds(5)));
				Future<OidcProviderMetadata> one = pool.submit(() -> cache.get(deadline())); Future<OidcProviderMetadata> two = pool.submit(() -> cache.get(deadline()));
				assertTrue(cache.awaitWaitersForTests(2,Duration.ofSeconds(5)));
				assertEquals(OAuthException.Reason.NETWORK_FAILURE, assertThrows(OAuthTransportException.class, () -> cache.get(Deadline.fromNow(Duration.ZERO))).getReason());
				Future<OAuthException.Reason> interrupted = pool.submit(() -> { Thread.currentThread().interrupt(); try { cache.get(deadline()); throw new AssertionError(); } catch (OAuthException failure) { assertTrue(Thread.currentThread().isInterrupted()); return failure.getReason(); } });
				assertEquals(OAuthException.Reason.INTERRUPTED,interrupted.get(5,TimeUnit.SECONDS));
				held.release(); OidcProviderMetadata result = leader.get(5,TimeUnit.SECONDS); assertSame(result,one.get(5,TimeUnit.SECONDS)); assertSame(result,two.get(5,TimeUnit.SECONDS)); assertEquals(1,server.getHitCount(PATH));
			} finally { held.release(); pool.shutdownNow(); assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS)); }
		}
	}
	@Test
	void overdueFlightCannotPublishAfterReplacement() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TestHttpsServer.HeldScript held = TestHttpsServer.HeldScript.fromResponse(TestHttpsServer.Response.fromJson(200,json(fields(server)))); server.script(PATH,held);
			AtomicLong nanos = new AtomicLong(); OidcProviderCache<OidcProviderMetadata> cache = cache(server,RewindableClock.fromInstant(NOW),nanos); ExecutorService pool=Executors.newSingleThreadExecutor();
			try {
				Future<OidcProviderMetadata> old = pool.submit(() -> cache.get(deadline())); assertTrue(held.awaitHeldCount(1,Duration.ofSeconds(5)));
				nanos.set(Duration.ofSeconds(21).toNanos()); script(server,fields(server),"max-age=60"); OidcProviderMetadata replacement=cache.get(deadline()); held.release();
				assertInstanceOf(OAuthTransportException.class,assertThrows(ExecutionException.class, () -> old.get(5,TimeUnit.SECONDS)).getCause());
				assertSame(replacement,cache.get(deadline())); assertEquals(2,server.getHitCount(PATH));
			} finally { held.release();pool.shutdownNow();assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS)); }
		}
	}
	@Test
	void cacheMaximumAgeAndNoStoreAreClamped() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			RewindableClock clock=RewindableClock.fromInstant(NOW);AtomicLong nanos=new AtomicLong();script(server,fields(server),"max-age=99999");OidcProviderCache<OidcProviderMetadata> cache=cache(server,clock,nanos);
			OidcProviderMetadata first=cache.get(deadline());clock.advance(Duration.ofSeconds(59));assertSame(first,cache.get(deadline()));clock.advance(Duration.ofSeconds(1));assertNotSame(first,cache.get(deadline()));
			nanos.addAndGet(Duration.ofSeconds(31).toNanos());script(server,fields(server),"no-store");clock.advance(Duration.ofSeconds(61));OidcProviderMetadata noStore=cache.get(deadline());clock.advance(Duration.ofSeconds(29));assertSame(noStore,cache.get(deadline()));clock.advance(Duration.ofSeconds(1));assertNotSame(noStore,cache.get(deadline()));assertEquals(4,server.getHitCount(PATH));
		}
	}
	@Test
	void builderRejectsBadIssuerAndCacheOrderingWithoutIo() {
		for(String issuer:List.of("https://issuer.example?query=x","https://issuer.example/#frag","http://remote.example","https://user:pass@issuer.example"))
			assertThrows(IllegalArgumentException.class,()->OidcClient.withIssuer(issuer).clientId(CLIENT).redirectUri(CALLBACK).build());
		assertThrows(IllegalArgumentException.class,()->OidcClient.withIssuer("https://issuer.example").clientId(CLIENT).redirectUri(CALLBACK).trustedAudiences(Set.of("")).build());
		assertThrows(IllegalArgumentException.class,()->OidcClient.withIssuer("https://issuer.example").clientId(CLIENT).redirectUri(CALLBACK)
				.minimumTimeToLive(Duration.ofMinutes(10)).defaultTimeToLive(Duration.ofMinutes(1)).build());
	}
	@Test
	void concurrentMetadataRefreshCannotChangeAnInFlightCallbacksKeyPolicy() throws Exception {
		try (TestHttpsServer server=TestHttpsServer.start()) {
			RewindableClock clock=RewindableClock.fromInstant(NOW);script(server,fields(server),"max-age=30");
			OidcClient client=shortTtl(builder(server,clock)).jwksSource(null).build();AuthorizationRedirect redirect=client.beginAuthentication();
			String compact=token(issuer(server),nonce(redirect),clock.instant());
			TestHttpsServer.HeldScript held=TestHttpsServer.HeldScript.fromResponse(TestHttpsServer.Response.fromJson(200,"{\"access_token\":\"test-only-access\",\"token_type\":\"Bearer\",\"id_token\":"+JsonText.string(compact)+"}"));server.script("/token",held);
			server.script("/jwks",TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJwks(keyJson())));
			PendingAuthorizationSource pending=source(redirect,clock);ExecutorService pool=Executors.newSingleThreadExecutor();
			try {
				Future<OidcAuthentication> result=pool.submit(()->assertInstanceOf(OidcAuthenticationResult.Succeeded.class, client.completeAuthenticationResult(callback(redirect),pending,CALLBACK)).getAuthentication());assertTrue(held.awaitHeldCount(1,Duration.ofSeconds(5)));
				clock.advance(Duration.ofSeconds(31));Map<String,String> changed=fields(server);changed.put("jwks_uri",JsonText.string(server.uri("/new-jwks").toString()));script(server,changed,"max-age=30");
				server.script("/new-jwks",TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.fromJwks("{\"keys\":[]}")));
				assertEquals(JwksUnavailableException.Reason.NO_USABLE_KEY,assertThrows(JwksUnavailableException.class,client::warmUp).getReason());held.release();
				assertEquals("subject",result.get(5,TimeUnit.SECONDS).getSubject());assertEquals(1,server.getHitCount("/jwks"));assertEquals(1,server.getHitCount("/new-jwks"));
			} finally { held.release();pool.shutdownNow();assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS)); }
		}
	}
	@Test
	void discoveryCannotResetCompletionOrWarmupDeadline() throws Exception {
		try (TestHttpsServer server=TestHttpsServer.start()) {
			RewindableClock clock=RewindableClock.fromInstant(NOW);script(server,fields(server),"max-age=60");
			OidcObserver slow=new OidcObserver() {
				@Override public void didRequestEndpoint(@NonNull OAuthEndpoint kind,@NonNull URI uri,@NonNull Integer status,@NonNull Duration elapsed) {
					if(kind==OAuthEndpoint.METADATA)try {new CountDownLatch(1).await(2,TimeUnit.SECONDS);}catch(InterruptedException failure){Thread.currentThread().interrupt();}
				}
			};
			OidcClient explicit=OidcClient.withProviderMetadata(assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class, OidcProviderMetadata.fromJsonResult(issuer(server),json(fields(server)))).getMetadata())
					.clientId(CLIENT).redirectUri(CALLBACK).clock(clock).httpClient(TestTls.httpClient()).build();AuthorizationRedirect redirect=explicit.beginAuthentication();
			OidcClient lazy=builder(server,clock).requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1)).observer(slow).build();
			assertEquals(OAuthException.Reason.NETWORK_FAILURE,assertThrows(OAuthTransportException.class,()->lazy.completeAuthenticationResult(callback(redirect),source(redirect,clock),CALLBACK)).getReason());
			assertEquals(0,server.getHitCount("/token"));
			OidcClient warm=builder(server,clock).jwksSource(null).requestTimeout(Duration.ofSeconds(1)).totalDeadline(Duration.ofSeconds(1)).observer(slow).build();
			assertEquals(OAuthException.Reason.NETWORK_FAILURE,assertThrows(OAuthTransportException.class,warm::warmUp).getReason());assertEquals(0,server.getHitCount("/jwks"));assertEquals(2,server.getHitCount(PATH));
		}
	}
	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> capturedProvidersParseOfflineWithExactIssuer() {
		return Stream.of("google/2026-09-28/openid-configuration.json","apple/2026-09-28/openid-configuration.json","entra/2026-09-27/tenant-v2-openid.json")
				.map(path->DynamicTest.dynamicTest(path,()->{
					String document;try(var input=Objects.requireNonNull(OidcDiscoveryTests.class.getResourceAsStream("/fixtures/"+path))){document=new String(input.readAllBytes(),StandardCharsets.UTF_8);}
					JsonObject parsed=(JsonObject)com.revetsec.internal.json.JsonCodec.parse(document.getBytes(StandardCharsets.UTF_8),com.revetsec.internal.json.JsonLimits.protocolDocument(256*1024));
					String issuer=((JsonString)Objects.requireNonNull(parsed.getMembers().get("issuer"))).getValue();OidcProviderMetadata provider=assertInstanceOf(OidcProviderMetadataParseResult.Succeeded.class, OidcProviderMetadata.fromJsonResult(issuer,document)).getMetadata();
					assertEquals(issuer,provider.getIssuer());assertTrue(provider.getIdTokenSigningAlgValuesSupported().contains("RS256"));assertTrue(provider.getResponseTypesSupported().contains("code"));
				}));
	}
	private static @NonNull OidcProviderCache<@NonNull OidcProviderMetadata> cache(@NonNull TestHttpsServer server,@NonNull Clock clock,@NonNull AtomicLong nanos) {
		return new OidcProviderCache<>(URI.create(issuer(server)),HttpExchange.fromHttpClient(TestTls.httpClient(),OutboundUriPolicy.defaultInstance(),false),
				OutboundUriPolicy.defaultInstance(),false,Duration.ofSeconds(10),clock,OidcObserver.disabledInstance(),Duration.ofSeconds(30),Duration.ofSeconds(30),Duration.ofSeconds(60),Duration.ofSeconds(30),Duration.ZERO,metadata -> metadata,nanos::get);
	}
	private static @NonNull Deadline deadline() { return Deadline.fromNow(Duration.ofSeconds(15)); }
	private static @NonNull String issuer(@NonNull TestHttpsServer server) { return server.uri("/tenant/").toString(); }
	private static OidcClient.@NonNull Builder builder(@NonNull TestHttpsServer server,@NonNull Clock clock) { return OidcClient.withIssuer(issuer(server)).clientId(CLIENT).redirectUri(CALLBACK).clock(clock).httpClient(TestTls.httpClient()).jwksSource(keys()); }
	private static OidcClient.@NonNull Builder shortTtl(OidcClient.@NonNull Builder builder) { return builder.minimumTimeToLive(Duration.ofSeconds(30)).defaultTimeToLive(Duration.ofSeconds(30)).maximumTimeToLive(Duration.ofMinutes(1)).discoveryCooldown(Duration.ofSeconds(1)); }
	private static @NonNull JwksSource keys() { return StaticJwksSource.fromJwks(assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(keyJson())).getJwks()); }
	private static @NonNull String keyJson() { return TestJwk.withFixture(TestJwk.Fixture.IDP_SIGNING_RSA_2048).kid("key").alg("RS256").toKeySetJson(); }
	private static @NonNull Map<@NonNull String,@NonNull String> publicFields() {
		Map<String,String> map=new LinkedHashMap<>(); map.put("issuer",JsonText.string("https://issuer.example"));
		map.put("authorization_endpoint",JsonText.string("https://issuer.example/auth"));map.put("token_endpoint",JsonText.string("https://issuer.example/token"));map.put("jwks_uri",JsonText.string("https://issuer.example/jwks"));
		map.put("subject_types_supported","[\"public\"]");map.put("id_token_signing_alg_values_supported","[\"RS256\"]");map.put("response_types_supported","[\"code\"]"); return map;
	}
	private static @NonNull Map<@NonNull String,@NonNull String> fields(@NonNull TestHttpsServer server) {
		Map<String,String> map=publicFields();map.put("issuer",JsonText.string(issuer(server)));
		map.put("authorization_endpoint",JsonText.string(server.uri("/authorize").toString()));map.put("token_endpoint",JsonText.string(server.uri("/token").toString()));map.put("jwks_uri",JsonText.string(server.uri("/jwks").toString()));return map;
	}
	private static @NonNull String json(@NonNull Map<@NonNull String,@NonNull String> fields) { return JsonText.object(new ArrayList<>(fields.entrySet())); }
	private static void script(@NonNull TestHttpsServer server,@NonNull Map<@NonNull String,@NonNull String> fields,@NonNull String cache) { server.script(PATH,TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200).header("Content-Type","application/json").header("Cache-Control",cache).body(json(fields)).build())); }
	private static @NonNull String nonce(@NonNull AuthorizationRedirect redirect) throws Exception { return QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValues("nonce").get(0); }
	private static @NonNull String query(@NonNull AuthorizationRedirect redirect) throws Exception { return "code=TEST-ONLY-CODE&state="+URLEncoder.encode(QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery()).getValues("state").get(0),StandardCharsets.UTF_8); }
	private static @NonNull AuthorizationResponse callback(@NonNull AuthorizationRedirect redirect) throws Exception { return assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult(query(redirect))).getResponse(); }
	private static @NonNull PendingAuthorizationSource source(@NonNull AuthorizationRedirect redirect,@NonNull Clock clock) { StateSealer sealer=StateSealer.withActiveKey(TestSealers.fixedKey("oidc-discovery")).clock(clock).build();String sealed=redirect.getPendingAuthorization().toSealedForm(sealer,"oidc-discovery");return PendingAuthorizationSource.fromSealedForm(sealed,sealer,"oidc-discovery"); }
	private static @NonNull String token(@NonNull String issuer,@NonNull String nonce,@NonNull Instant now) { return token(TestJws.Algorithm.RS256,TestJwk.Fixture.IDP_SIGNING_RSA_2048,issuer,nonce,now); }
	private static @NonNull String token(TestJws.@NonNull Algorithm algorithm,TestJwk.@NonNull Fixture key,@NonNull String issuer,@NonNull String nonce,@NonNull Instant now) { return TestJws.withAlgorithm(algorithm).kid("key").payload(JsonText.object(List.of(Map.entry("iss",JsonText.string(issuer)),Map.entry("sub","\"subject\""),Map.entry("aud",JsonText.string(CLIENT)),Map.entry("iat",Long.toString(now.getEpochSecond())),Map.entry("exp",Long.toString(now.plusSeconds(300).getEpochSecond())),Map.entry("nonce",JsonText.string(nonce))))).sign(key.getPrivateKey()); }
}
