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
import com.revetsec.testing.TestTls;
import java.net.URI;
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

/** RFC 8693 token exchange: the exact request, and what a response must say before its token is released. */
final class TokenExchangeTests {
	private static final String ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";
	private static final String ID_JAG = "urn:ietf:params:oauth:token-type:id-jag";
	private static final SecurityToken SUBJECT = SecurityToken.fromBearerToken(Phase2Fixtures.bearer("TEST-ONLY-subject"));

	@Test void everyConfiguredFieldIsSentOnceAndInOrder() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 200, issued(ACCESS_TOKEN, "Bearer", ""));
			TokenExchangeRequest request = TokenExchangeRequest.withSubjectToken(SUBJECT)
					.actorToken(SecurityToken.fromValue(SecurityTokenType.idTokenInstance(), "TEST-ONLY-actor"))
					.requestedTokenType(SecurityTokenType.accessTokenInstance()).audiences(List.of("orders-api", "billing api")).build();
			TokenRequestOptions options = TokenRequestOptions.builder().scopes(Set.of("write", "read"))
					.resources(List.of(URI.create("https://orders.example"), URI.create("https://billing.example")))
					.additionalParameters(Map.of("subject_issuer", "corporate")).build();
			TokenResponse tokens = assertInstanceOf(OAuthTokenExchangeResult.AccessTokenIssued.class,
					client(server).requestTokenExchangeResult(request, options)).getTokens();
			assertEquals("TEST-ONLY-issued", tokens.getAccessToken().getValue());
			assertEquals(Set.of("read", "write"), tokens.getGrantedScopes().orElseThrow());
			assertEquals("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=TEST-ONLY-subject"
					+ "&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token&actor_token=TEST-ONLY-actor"
					+ "&actor_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aid_token"
					+ "&requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token&audience=orders-api"
					+ "&audience=billing+api&scope=read+write&resource=https%3A%2F%2Forders.example&resource=https%3A%2F%2Fbilling.example"
					+ "&subject_issuer=corporate", server.getRequests("/token").get(0).getBodyAsString());
		}
	}

	@Test void unsetFieldsAndTheClientsOwnScopesAndResourcesAreNotSent() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 200, issued(ACCESS_TOKEN, "Bearer", ""));
			OAuthClient client = WorkloadFixtures.client(metadata(server).tokenEndpointAuthMethodsSupported(null).build(), secret())
					.scopes(Set.of("openid", "admin")).resources(List.of(URI.create("https://api.example/default"))).build();
			TokenResponse tokens = assertInstanceOf(OAuthTokenExchangeResult.AccessTokenIssued.class,
					client.requestTokenExchangeResult(TokenExchangeRequest.withSubjectToken(SUBJECT).build(), noOptions())).getTokens();
			assertEquals(Optional.empty(), tokens.getGrantedScopes());
			QueryParameters form = form(server, "/token");
			for (String absent : List.of("scope", "resource", "audience", "requested_token_type", "actor_token", "actor_token_type"))
				assertEquals(List.of(), form.getValues(absent), absent);
		}
	}

	// Okta labels an ID-JAG Bearer. Only issued_token_type says what it is.
	@TestFactory @NonNull Stream<@NonNull DynamicTest> aTokenOfAnotherTypeIsNeverAnAccessToken() {
		return Stream.of("N_A", "Bearer").map(tokenType -> DynamicTest.dynamicTest(tokenType, () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				respond(server, "/token", 200, issued(ID_JAG, tokenType, ",\"expires_in\":300,\"scope\":\"read\",\"refresh_token\":\"TEST-ONLY-refresh\""));
				OAuthTokenExchangeResult result = client(server).requestTokenExchangeResult(TokenExchangeRequest.withSubjectToken(SUBJECT)
						.requestedTokenType(SecurityTokenType.fromUri(ID_JAG)).build(), noOptions());
				OAuthTokenExchangeResult.SecurityTokenIssued token = assertInstanceOf(OAuthTokenExchangeResult.SecurityTokenIssued.class, result);
				assertEquals("TEST-ONLY-issued", token.getValue());
				assertEquals(ID_JAG, token.getSecurityToken().getType().getUri());
				assertEquals(NOW.plusSeconds(300), token.getExpiresAt().orElseThrow());
				assertEquals(Set.of("read"), token.getGrantedScopes().orElseThrow());
				assertFalse(result.toString().contains("TEST-ONLY"));

				respond(server, "/token", 200, TOKENS);
				assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client(server).requestJwtBearerResult(token.getSecurityToken(), noOptions()));
				assertEquals(List.of("TEST-ONLY-issued"), form(server, "/token").getValues("assertion"));
			}
		}));
	}

	@Test void anIssuedIdTokenCarriesItsTypeAndAbsentDetailsStayAbsent() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			respond(server, "/token", 200, issued("urn:ietf:params:oauth:token-type:id_token", "N_A", ""));
			OAuthTokenExchangeResult.SecurityTokenIssued token = assertInstanceOf(OAuthTokenExchangeResult.SecurityTokenIssued.class,
					client(server).requestTokenExchangeResult(TokenExchangeRequest.withSubjectToken(SUBJECT)
							.requestedTokenType(SecurityTokenType.idTokenInstance()).build(), noOptions()));
			assertEquals(SecurityTokenType.idTokenInstance(), token.getSecurityToken().getType());
			assertEquals(Optional.empty(), token.getExpiresAt());
			assertEquals(Optional.empty(), token.getGrantedScopes());
		}
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> aContradictoryResponseReleasesNothing() {
		SecurityTokenType idJag = SecurityTokenType.fromUri(ID_JAG);
		SecurityTokenType access = SecurityTokenType.accessTokenInstance();
		OAuthException.Reason mismatch = OAuthException.Reason.ISSUED_TOKEN_TYPE_MISMATCH;
		OAuthException.Reason malformed = OAuthException.Reason.DOCUMENT_MALFORMED;
		Map<String, Case> cases = new LinkedHashMap<>();
		cases.put("another type than requested", new Case(Optional.of(idJag), issued(ACCESS_TOKEN, "Bearer", ""), mismatch));
		cases.put("another type than an access token", new Case(Optional.of(access), issued(ID_JAG, "Bearer", ""), mismatch));
		cases.put("another type than the default", new Case(Optional.empty(), issued(ID_JAG, "Bearer", ""), mismatch));
		cases.put("the generic JWT type", new Case(Optional.empty(), issued("urn:ietf:params:oauth:token-type:jwt", "Bearer", ""), mismatch));
		cases.put("another case", new Case(Optional.empty(), issued(ACCESS_TOKEN.toUpperCase(java.util.Locale.ROOT), "Bearer", ""), mismatch));
		cases.put("no issued type", new Case(Optional.empty(), TOKENS, malformed));
		cases.put("a null issued type", new Case(Optional.empty(), TOKENS.replace("}", ",\"issued_token_type\":null}"), malformed));
		cases.put("an issued type list", new Case(Optional.empty(), TOKENS.replace("}", ",\"issued_token_type\":[\"" + ACCESS_TOKEN + "\"]}"), malformed));
		cases.put("an access token that is none", new Case(Optional.empty(), issued(ACCESS_TOKEN, "n_a", ""), malformed));
		cases.put("no token type", new Case(Optional.empty(), issued(ACCESS_TOKEN, "Bearer", "").replace("token_type\":\"Bearer", "other\":\"Bearer"), malformed));
		cases.put("an error beside the token", new Case(Optional.empty(), issued(ACCESS_TOKEN, "Bearer", ",\"error\":\"invalid_request\""), malformed));
		cases.put("a token with a line ending", new Case(Optional.of(idJag), issued(ID_JAG, "N_A", "").replace("TEST-ONLY-issued", "TEST-ONLY\\n"), malformed));
		return cases.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
			try (TestHttpsServer server = TestHttpsServer.start()) {
				respond(server, "/token", 200, entry.getValue().response);
				Events events = new Events();
				OAuthClient client = WorkloadFixtures.client(metadata(server).tokenEndpointAuthMethodsSupported(null).build(), secret()).observer(events).build();
				OAuthException failure = assertThrows(OAuthException.class, () -> client.requestTokenExchangeResult(
						TokenExchangeRequest.withSubjectToken(SUBJECT).requestedTokenType(entry.getValue().requested.orElse(null)).build(), noOptions()));
				assertEquals(entry.getValue().reason, failure.getReason());
				assertEquals(failure.getReason() == mismatch, failure instanceof OAuthValidationException);
				assertFalse(failure.isTemporaryCondition());
				assertFalse(failure.toString().contains("TEST-ONLY"));
				events.assertFailed(failure, "will TOKEN", "did TOKEN", "failed TOKEN");
				assertEquals(1, server.getHitCount("/token"));
			}
		}));
	}

	private record Case(@NonNull Optional<@NonNull SecurityTokenType> requested, @NonNull String response,
			OAuthException.@NonNull Reason reason) { }

	@Test void aRejectionIsAValueAndOtherFailuresRemainExceptionsWithoutARetry() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TokenExchangeRequest request = TokenExchangeRequest.withSubjectToken(SUBJECT).audiences(List.of("unknown")).build();
			for (int status : List.of(400, 200)) {
				respond(server, "/token", status, "{\"error\":\"invalid_target\"}");
				OAuthTokenExchangeResult.Rejected rejected = assertInstanceOf(OAuthTokenExchangeResult.Rejected.class,
						client(server).requestTokenExchangeResult(request, noOptions()));
				assertEquals(OAuthEndpointError.INVALID_TARGET, rejected.getError());
				assertEquals(status, rejected.getStatus());
			}
			for (int status : List.of(429, 500)) {
				respond(server, "/token", status, "{\"error\":\"invalid_target\"}");
				assertEquals(status, assertThrows(OAuthErrorResponseException.class,
						() -> client(server).requestTokenExchangeResult(request, noOptions())).getStatus());
			}
			assertEquals(4, server.getHitCount("/token"));
		}
	}

	@SuppressWarnings("NullAway") // Deliberately violates required-null contracts.
	@Test void anUnusableRequestIsRefusedBeforeAnythingIsSent() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			TokenExchangeRequest request = TokenExchangeRequest.withSubjectToken(SUBJECT).build();
			OAuthClient publicClient = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId(CLIENT)
					.clientAuthentication(ClientAuthentication.noneInstance()).httpClient(TestTls.httpClient()).build();
			assertThrows(IllegalStateException.class, () -> publicClient.requestTokenExchangeResult(request, noOptions()));
			OAuthClient client = OAuthClient.withIssuer(server.getBaseUri().toString()).clientId(CLIENT)
					.clientAuthentication(secret()).httpClient(TestTls.httpClient()).build();
			assertThrows(IllegalArgumentException.class, () -> client.requestTokenExchangeResult(request,
					TokenRequestOptions.builder().additionalParameters(Map.of("audience", "orders-api")).build()));
			assertThrows(NullPointerException.class, () -> client.requestTokenExchangeResult(null, noOptions()));
			assertThrows(NullPointerException.class, () -> client.requestTokenExchangeResult(request, null));
			assertEquals(0, server.getRequests().size());
		}
	}

	@SuppressWarnings("NullAway") // Deliberately violates required-null contracts.
	@Test void valuesAreCheckedCopiedAndRedacted() {
		SecurityTokenType type = SecurityTokenType.fromUri(ID_JAG);
		assertEquals(type, SecurityTokenType.fromUri(ID_JAG));
		assertEquals(type.hashCode(), SecurityTokenType.fromUri(ID_JAG).hashCode());
		assertNotEquals(type, SecurityTokenType.fromUri(ID_JAG + "x"));
		assertEquals(SecurityTokenType.accessTokenInstance(), SecurityTokenType.fromUri(ACCESS_TOKEN));
		assertEquals("SecurityTokenType{uri=" + ID_JAG + "}", type.toString());
		assertEquals(255, SecurityTokenType.fromUri("urn:" + "x".repeat(251)).getUri().length());
		for (String invalid : List.of("", "access_token", "/relative", "urn:" + "x".repeat(252), "urn:a b", "urn:\u00e9", "urn:a\n", "urn:a\u007f"))
			assertThrows(IllegalArgumentException.class, () -> SecurityTokenType.fromUri(invalid), invalid);

		assertEquals("a b~", SecurityToken.fromValue(type, "a b~").value());
		for (String invalid : List.of("", "a\n", "a\u007f", "\u00e9"))
			assertThrows(IllegalArgumentException.class, () -> SecurityToken.fromValue(type, invalid));
		SecurityToken obtained = SecurityToken.fromAccessToken(new AccessToken("TEST-ONLY-own", "Bearer", null));
		assertEquals("TEST-ONLY-own", obtained.value());
		assertEquals(SecurityTokenType.accessTokenInstance(), obtained.getType());
		assertEquals(SecurityTokenType.accessTokenInstance(), SUBJECT.getType());
		assertNotEquals(SecurityToken.fromValue(type, "same"), SecurityToken.fromValue(type, "same"));

		List<String> audiences = new java.util.ArrayList<>(List.of("first"));
		TokenExchangeRequest.Builder builder = TokenExchangeRequest.withSubjectToken(SUBJECT).audiences(audiences)
				.actorToken(obtained).requestedTokenType(type);
		TokenExchangeRequest request = builder.build();
		audiences.add("second");
		assertEquals(List.of("first"), request.getAudiences());
		assertSame(SUBJECT, request.getSubjectToken());
		assertSame(obtained, request.getActorToken().orElseThrow());
		assertSame(type, request.getRequestedTokenType().orElseThrow());
		TokenExchangeRequest cleared = builder.audiences(null).actorToken(null).requestedTokenType(null).build();
		assertEquals(List.of(), cleared.getAudiences());
		assertTrue(cleared.getActorToken().isEmpty() && cleared.getRequestedTokenType().isEmpty());
		for (String invalid : List.of("", "a\n"))
			assertThrows(IllegalArgumentException.class, () -> builder.audiences(List.of(invalid)));
		assertThrows(NullPointerException.class, () -> TokenExchangeRequest.withSubjectToken(null));
		for (Object value : List.of(SUBJECT, obtained, builder, request))
			assertFalse(value.toString().contains("TEST-ONLY"));
	}

	private static @NonNull OAuthClient client(@NonNull TestHttpsServer server) {
		return WorkloadFixtures.client(metadata(server).tokenEndpointAuthMethodsSupported(null).build(), secret()).build();
	}

	private static @NonNull String issued(@NonNull String type, @NonNull String tokenType, @NonNull String more) {
		return "{\"access_token\":\"TEST-ONLY-issued\",\"issued_token_type\":\"" + type + "\",\"token_type\":\"" + tokenType + "\"" + more + "}";
	}
}
