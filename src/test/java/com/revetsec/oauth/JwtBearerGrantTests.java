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
import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import static com.revetsec.oauth.WorkloadFixtures.*;
import static org.junit.jupiter.api.Assertions.*;

/** The JWT bearer grant, Microsoft Entra's on-behalf-of form of it, and the claims challenge of a rejected request. */
final class JwtBearerGrantTests {
	private static final String CHALLENGE = "{\"access_token\":{\"polids\":{\"essential\":true,\"values\":[\"TEST-ONLY-policy\"]}}}";

	@Test void aReceivedAccessTokenIsPresentedOnBehalfOfItsUser() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 200, "{\"access_token\":\"TEST-ONLY-issued\",\"token_type\":\"Bearer\",\"expires_in\":300,"
					+ "\"refresh_token\":\"TEST-ONLY-refresh\",\"id_token\":\"TEST-ONLY-id\"}");
			Events events = new Events();
			// Defaults that would widen the request if they were inherited.
			OAuthClient client = client(metadata(server).tokenEndpointAuthMethodsSupported(null).build(), secret())
					.scopes(Set.of("openid", "admin")).resources(List.of(URI.create("https://api.example/default")))
					.observer(events).build();
			OAuthTokenRequestResult result = client.requestJwtBearerResult(
					SecurityToken.fromBearerToken(Phase2Fixtures.bearer("TEST-ONLY-received")), TokenRequestOptions.builder()
							.scopes(Set.of("https://graph.microsoft.com/User.Read", "offline_access"))
							.additionalParameters(Map.of("requested_token_use", "on_behalf_of")).build());
			TokenResponse tokens = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, result).getTokens();
			assertEquals("TEST-ONLY-issued", tokens.getAccessToken().getValue());
			assertEquals("TEST-ONLY-refresh", tokens.getRefreshToken().orElseThrow().getValue());
			assertEquals(NOW.plusSeconds(300), tokens.getExpiresAt().orElseThrow());
			assertEquals(Set.of("https://graph.microsoft.com/User.Read", "offline_access"), tokens.getGrantedScopes().orElseThrow());
			assertTrue(tokens.getParameter("id_token").isEmpty());
			assertEquals("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=TEST-ONLY-received"
					+ "&scope=https%3A%2F%2Fgraph.microsoft.com%2FUser.Read+offline_access&requested_token_use=on_behalf_of",
					server.getRequests("/token").get(0).getBodyAsString());
			assertTrue(server.getRequests("/token").get(0).getHeader("Authorization").orElseThrow().startsWith("Basic "));
			assertEquals(List.of("will TOKEN", "did TOKEN"), events.names);
		}
	}

	@Test void onlyTheRequestsOwnScopesAndResourcesAreSentAndUnknownGrantedScopesStayUnknown() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 200, TOKENS);
			OAuthClient client = client(metadata(server).tokenEndpointAuthMethodsSupported(null).build(), secret())
					.scopes(Set.of("openid")).resources(List.of(URI.create("https://api.example/default"))).build();
			SecurityToken assertion = SecurityToken.fromValue(SecurityTokenType.fromUri("urn:ietf:params:oauth:token-type:id-jag"), "a.b.c");
			TokenResponse tokens = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class,
					client.requestJwtBearerResult(assertion, noOptions())).getTokens();
			assertEquals(Optional.empty(), tokens.getGrantedScopes());
			QueryParameters form = form(server, "/token");
			assertEquals(List.of("a.b.c"), form.getValues("assertion"));
			assertEquals(List.of(), form.getValues("scope"));
			assertEquals(List.of(), form.getValues("resource"));
			assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestJwtBearerResult(assertion,
					TokenRequestOptions.builder().scopes(Set.of()).resources(List.of(URI.create("https://one.example"),
							URI.create("https://two.example"))).build()));
			assertEquals(List.of(), form(server, "/token").getValues("scope"));
			assertEquals(List.of("https://one.example", "https://two.example"), form(server, "/token").getValues("resource"));
		}
	}

	@Test void aRejectedAssertionIsNotSentAgainAndOtherFailuresRemainExceptions() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OAuthClient client = client(metadata(server).tokenEndpointAuthMethodsSupported(null).build(), secret()).build();
			SecurityToken assertion = SecurityToken.fromValue(SecurityTokenType.accessTokenInstance(), "TEST-ONLY-subject");
			respond(server, "/token", 400, "{\"error\":\"invalid_grant\"}");
			OAuthTokenRequestResult.Rejected rejected = assertInstanceOf(OAuthTokenRequestResult.Rejected.class,
					client.requestJwtBearerResult(assertion, noOptions()));
			assertEquals(OAuthEndpointError.INVALID_GRANT, rejected.getError());
			assertEquals(400, rejected.getStatus());
			assertEquals(1, server.getHitCount("/token"));
			respond(server, "/token", 503, "{\"error\":\"interaction_required\"}");
			assertEquals(503, assertThrows(OAuthErrorResponseException.class,
					() -> client.requestJwtBearerResult(assertion, noOptions())).getStatus());
			assertEquals(2, server.getHitCount("/token"));
		}
	}

	@SuppressWarnings("NullAway") // Deliberately violates required-null contracts.
	@Test void aPublicClientAndMissingArgumentsAreRefusedBeforeAnyRequest() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			SecurityToken assertion = SecurityToken.fromValue(SecurityTokenType.accessTokenInstance(), "TEST-ONLY-subject");
			OAuthClient client = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId(CLIENT)
					.clientAuthentication(ClientAuthentication.noneInstance()).httpClient(com.revetsec.testing.TestTls.httpClient()).build();
			assertThrows(IllegalStateException.class, () -> client.requestJwtBearerResult(assertion, noOptions()));
			assertThrows(NullPointerException.class, () -> client.requestJwtBearerResult(null, noOptions()));
			assertThrows(NullPointerException.class, () -> client.requestJwtBearerResult(assertion, null));
			assertEquals(0, server.getRequests().size());
		}
	}

	@Test void theFieldsOfBothGrantsAreReservedAndProviderParametersAreNot() {
		for (String name : List.of("assertion", "subject_token", "subject_token_type", "actor_token", "actor_token_type", "requested_token_type"))
			assertThrows(IllegalArgumentException.class, () -> TokenRequestOptions.builder().additionalParameters(Map.of(name, "injected")));
		assertEquals(Map.of("audience", "api", "requested_token_use", "on_behalf_of"), TokenRequestOptions.builder()
				.additionalParameters(Map.of("audience", "api", "requested_token_use", "on_behalf_of")).build().getAdditionalParameters());
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> aClaimsChallengeIsReleasedOnlyInItsDocumentedForm() {
		String longest = "{\"x\":\"" + "a".repeat(8_192 - 8) + "\"}";
		assertEquals(8_192, longest.length());
		Map<String, Map.Entry<String, Optional<String>>> cases = new LinkedHashMap<>();
		cases.put("object", Map.entry(error("interaction_required", quoted(CHALLENGE)), Optional.of(CHALLENGE)));
		cases.put("longest", Map.entry(error("interaction_required", quoted(longest)), Optional.of(longest)));
		cases.put("absent", Map.entry("{\"error\":\"interaction_required\"}", Optional.empty()));
		cases.put("another error", Map.entry(error("invalid_grant", quoted(CHALLENGE)), Optional.empty()));
		cases.put("too long", Map.entry(error("interaction_required", quoted(longest.replace("\"}", "a\"}"))), Optional.empty()));
		cases.put("not a string", Map.entry(error("interaction_required", CHALLENGE), Optional.empty()));
		cases.put("not JSON", Map.entry(error("interaction_required", quoted("<script>")), Optional.empty()));
		cases.put("not an object", Map.entry(error("interaction_required", quoted("[{}]")), Optional.empty()));
		cases.put("repeated member", Map.entry(error("interaction_required", quoted("{\"a\":1,\"a\":2}")), Optional.empty()));
		cases.put("line ending", Map.entry(error("interaction_required", "\"{}\\r\\nSet-Cookie: a=b\""), Optional.empty()));
		cases.put("line ending inside the object", Map.entry(error("interaction_required", "\"{\\n}\""), Optional.empty()));
		cases.put("not ASCII", Map.entry(error("interaction_required", quoted("{\"a\":\"\u00e9\"}")), Optional.empty()));
		return cases.entrySet().stream().flatMap(entry -> Stream.of(400, 200).map(status ->
				DynamicTest.dynamicTest(entry.getKey() + " with status " + status, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				respond(server, "/token", status, entry.getValue().getKey());
				Events events = new Events();
				OAuthClient client = client(metadata(server).tokenEndpointAuthMethodsSupported(null).build(), secret()).observer(events).build();
				OAuthTokenRequestResult.Rejected rejected = assertInstanceOf(OAuthTokenRequestResult.Rejected.class,
						client.requestJwtBearerResult(SecurityToken.fromValue(SecurityTokenType.accessTokenInstance(), "TEST-ONLY-subject"), noOptions()));
				assertEquals(entry.getValue().getValue(), rejected.getClaimsChallenge());
				assertEquals(entry.getKey().equals("another error") ? OAuthEndpointError.INVALID_GRANT : OAuthEndpointError.INTERACTION_REQUIRED,
						rejected.getError());
				assertEquals(status, rejected.getStatus());
				assertFalse((rejected.toString() + events.failures.get(0)).contains("polids"));
			}
		})));
	}

	@Test void aRefreshReleasesTheChallengeTooAndACopiedFailureKeepsIt() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 400, error("interaction_required", quoted(CHALLENGE)));
			OAuthClient client = client(metadata(server).tokenEndpointAuthMethodsSupported(null).build(), secret()).build();
			assertEquals(Optional.of(CHALLENGE), assertInstanceOf(OAuthTokenRequestResult.Rejected.class,
					client.refreshResult(RefreshToken.fromValue("TEST-ONLY-refresh"), noOptions())).getClaimsChallenge());
		}
		OAuthErrorResponseException failure = OAuthErrorResponseException.fromResponse(400, "interaction_required",
				Optional.of(Duration.ofSeconds(2)), CHALLENGE);
		OAuthException copy = OAuthHttpErrors.copyForCaller(failure, 1);
		assertEquals(Optional.of(CHALLENGE), assertInstanceOf(OAuthTokenRequestResult.Rejected.class,
				OAuthTokenRequestResult.fromEndpoint(assertInstanceOf(OAuthErrorResponseException.class, copy))).getClaimsChallenge());
		assertFalse((failure + " " + copy).contains("polids"));
	}

	private static @NonNull String error(@NonNull String code, @NonNull String claims) {
		return "{\"error\":\"" + code + "\",\"error_description\":\"TEST-ONLY prose\",\"claims\":" + claims + "}";
	}

	private static @NonNull String quoted(@NonNull String json) { return "\"" + json.replace("\\", "\\\\").replace("\"", "\\\"") + "\""; }
}
