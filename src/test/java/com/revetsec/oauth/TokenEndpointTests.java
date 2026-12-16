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

import com.revetsec.internal.encoding.QueryParameters;
import com.revetsec.internal.Limits;
import com.revetsec.testing.TestClock;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestTls;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class TokenEndpointTests {
	private static final URI CALLBACK = URI.create("https://app.example/callback?fixed=1");

	@Test
	void codeExchangeSendsExactRedirectVerifierAndRepeatedResources() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(json(200,
					"{\"access_token\":\"token-value\",\"token_type\":\"Bearer\",\"expires_in\":60}")));
			OAuthClient client = client(server);
			AuthorizationRedirect redirect = client.beginAuthorization(AuthorizationRequestOptions.builder()
					.resources(List.of(URI.create("https://api.example/a"), URI.create("https://api.example/b")))
					.scopes(Set.of("one")).applicationData(Map.of("returnTo", "/account")).build());
			QueryParameters begin = QueryParameters.parse(redirect.getAuthorizationUri().getRawQuery());
			String state = begin.getValues("state").get(0);
			String sealed = redirect.getPendingAuthorization().toSealedForm(
					com.revetsec.testing.TestSealers.fromFixedKey(), "provider");
			TokenResponse tokens = assertInstanceOf(AuthorizationCompletionResult.Succeeded.class, client.completeAuthorizationResult(
					assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult("state=" + state + "&code=one-time-code")).getResponse(),
					PendingAuthorizationSource.fromSealedForm(sealed,
							com.revetsec.testing.TestSealers.fromFixedKey(), "provider"), CALLBACK)).getTokens();
			assertEquals("token-value", tokens.getAccessToken().getValue());
			assertEquals(Set.of("one"), tokens.getGrantedScopes().orElseThrow());
			assertEquals(Map.of("returnTo", "/account"), tokens.getApplicationData());
			assertEquals(1, server.getHitCount("/token"));
			TestHttpsServer.RecordedRequest request = server.getRequests("/token").get(0);
			assertEquals("POST", request.getMethod());
			assertEquals(null, request.getUri().getRawQuery());
			assertEquals("application/x-www-form-urlencoded", request.getHeader("Content-Type").orElseThrow());
			assertEquals("application/json", request.getHeader("Accept").orElseThrow());
			assertTrue(request.getUri().toString().indexOf("secret") < 0);
			QueryParameters form = QueryParameters.parse(request.getBodyAsString());
			assertEquals(List.of("authorization_code"), form.getValues("grant_type"));
			assertEquals(List.of("one-time-code"), form.getValues("code"));
			assertEquals(List.of(CALLBACK.toString()), form.getValues("redirect_uri"));
			assertEquals(List.of("https://api.example/a", "https://api.example/b"), form.getValues("resource"));
			String verifier = form.getValues("code_verifier").get(0);
			assertTrue(verifier.matches("[A-Za-z0-9_-]{43}"));
			String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256")
					.digest(verifier.getBytes(StandardCharsets.US_ASCII)));
			assertEquals(challenge, begin.getValues("code_challenge").get(0));
		}
	}

	@Test
	void twoHundredErrorAndUncertainFailureAreNeverRetried() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(json(200,
					"{\"error\":\"invalid_grant\"}")));
			OAuthClient client = client(server);
			assertEquals("invalid_grant", assertThrows(OAuthErrorResponseException.class, () ->
					client.requestClientCredentialsResult(TokenRequestOptions.builder().build()))
					.getErrorCode().orElseThrow());
			assertEquals(1, server.getHitCount("/token"));
			server.script("/token", TestHttpsServer.Script.fromResponse(json(503,
					"{\"error\":\"server_error\"}")));
			assertThrows(OAuthErrorResponseException.class, () ->
					client.requestClientCredentialsResult(TokenRequestOptions.builder().build()));
			assertEquals(2, server.getHitCount("/token"));
		}
	}

	@Test
	void nonTwoHundredErrorsAndSyntheticGithubTwoHundredErrorAreTyped() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			String githubBody;
			try (var stream = TokenEndpointTests.class.getResourceAsStream(
					"/com/revetsec/oauth/github-200-error-synthetic.json")) {
				githubBody = new String(java.util.Objects.requireNonNull(stream).readAllBytes(), StandardCharsets.UTF_8);
			}
			server.script("/token", TestHttpsServer.Script.fromSequence(List.of(
					json(400, "{\"error\":\"invalid_grant\"}"),
					TestHttpsServer.Response.withStatus(401).header("Content-Type", "application/json")
							.header("WWW-Authenticate", "Basic realm=\"test\"")
							.body("{\"error\":\"invalid_client\"}").build(),
					json(200, githubBody))));
			OAuthClient client = client(server);
			List<OAuthEndpointError> errors = List.of(OAuthEndpointError.INVALID_GRANT, OAuthEndpointError.INVALID_CLIENT);
			List<Integer> statuses = List.of(400, 401);
			for (int index = 0; index < errors.size(); index++) {
				OAuthTokenRequestResult.Rejected error = assertInstanceOf(OAuthTokenRequestResult.Rejected.class,
						client.requestClientCredentialsResult(TokenRequestOptions.builder().build()));
				assertEquals(errors.get(index), error.getError());
				assertEquals(statuses.get(index), error.getStatus());
			}
			OAuthErrorResponseException malformed = assertThrows(OAuthErrorResponseException.class,
					() -> client.requestClientCredentialsResult(TokenRequestOptions.builder().build()));
			assertEquals("bad_verification_code", malformed.getErrorCode().orElseThrow());
			assertEquals(200, malformed.getStatus());
			assertEquals(3, server.getHitCount("/token"));
		}
	}

	@Test
	void requestStartAndExpiryIncludeTimeSpentAtTheTokenEndpoint() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			Instant start = Instant.parse("2026-09-28T12:00:00Z");
			TestClock clock = TestClock.fromInstant(start);
			server.script("/token", exchange -> {
				clock.advance(Duration.ofSeconds(20));
				exchange.send(json(200, "{\"access_token\":\"token-value\",\"token_type\":\"Bearer\",\"expires_in\":60}"));
			});
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(
					AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString()).tokenEndpoint(server.uri("/token")).build())
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).clock(clock).build();
			TokenResponse tokens = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class,
					client.requestClientCredentialsResult(TokenRequestOptions.builder().build())).getTokens();
			assertEquals(start, tokens.getRequestStartedAt());
			assertEquals(Duration.ofSeconds(40), Duration.between(clock.instant(), tokens.getExpiresAt().orElseThrow()));
		}
	}

	@Test
	void publicClientCannotRequestClientCredentials() {
		AuthorizationServerMetadata metadata = AuthorizationServerMetadata.withIssuer("https://issuer.example")
				.authorizationEndpoint(URI.create("https://issuer.example/authorize"))
				.tokenEndpoint(URI.create("https://issuer.example/token")).build();
		OAuthClient publicClient = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("public")
				.clientAuthentication(ClientAuthentication.noneInstance()).build();
		assertThrows(IllegalStateException.class,
				() -> publicClient.requestClientCredentialsResult(TokenRequestOptions.builder().build()));
	}

	@Test
	void clientCredentialsScopeOverrideControlsFormAndGrantedScopes() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(json(200,
					"{\"access_token\":\"token-value\",\"token_type\":\"Bearer\"}")));
			OAuthClient client = client(server);
			TokenResponse scoped = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestClientCredentialsResult(
					TokenRequestOptions.builder().scopes(Set.of("requested")).build())).getTokens();
			assertEquals(Set.of("requested"), scoped.getGrantedScopes().orElseThrow());
			QueryParameters first = QueryParameters.parse(server.getRequests("/token").get(0).getBodyAsString());
			assertEquals(List.of("requested"), first.getValues("scope"));
			TokenResponse empty = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.requestClientCredentialsResult(
					TokenRequestOptions.builder().scopes(Set.of()).build())).getTokens();
			assertEquals(Set.of(), empty.getGrantedScopes().orElseThrow());
			QueryParameters second = QueryParameters.parse(server.getRequests("/token").get(1).getBodyAsString());
			assertTrue(!second.getValuesByName().containsKey("scope"));
		}
	}

	@Test
	void anEmptyScopeSurvivesEveryTokenRequestAndTheTokenSource() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OAuthClient client = client(server);
			for (String scope : List.of("\"\"", "[]")) {
				server.script("/token", TestHttpsServer.Script.fromResponse(json(200,
						"{\"access_token\":\"token-value\",\"token_type\":\"bearer\",\"expires_in\":28800,\"scope\":" + scope + "}")));
				TokenRequestOptions options = TokenRequestOptions.builder().scopes(Set.of("requested")).build();
				for (OAuthTokenRequestResult result : List.of(client.requestClientCredentialsResult(options),
						client.refreshResult(RefreshToken.fromValue("TEST-ONLY-refresh"), options))) {
					TokenResponse tokens = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, result).getTokens();
					assertEquals("", tokens.getScope().orElseThrow());
					assertEquals(Set.of(), tokens.getGrantedScopes().orElseThrow());
				}
				ClientCredentialsTokenSource source = ClientCredentialsTokenSource.withClient(client).scopes(Set.of("requested")).build();
				int hits = server.getHitCount("/token");
				AccessToken token = assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken();
				assertEquals("token-value", token.getValue());
				assertSame(token, assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult()).getAccessToken());
				assertEquals(hits + 1, server.getHitCount("/token"));
			}
		}
	}

	// Some providers label UTF-8 JSON with another charset. The label is not used, and the bytes must be UTF-8.
	@Test
	void jsonCharsetLabelsAreIgnoredAndTheBodyIsStrictUtf8() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			OAuthClient client = client(server);
			TokenRequestOptions options = TokenRequestOptions.builder().build();
			String body = "{\"access_token\":\"token-value\",\"token_type\":\"Bearer\",\"name\":\"Zo\u00eb \uc774\"}";
			for (String charset : List.of("ISO-8859-1", "EUC-KR", "utf-16", "\"unknown\"")) {
				server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200)
						.header("Content-Type", "application/json;charset=" + charset)
						.body(body.getBytes(StandardCharsets.UTF_8)).build()));
				TokenResponse tokens = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class,
						client.requestClientCredentialsResult(options)).getTokens();
				assertEquals(com.revetsec.json.JsonString.fromValue("Zo\u00eb \uc774"), tokens.getParameter("name").orElseThrow());
			}
			server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200)
					.header("Content-Type", "application/json;charset=ISO-8859-1")
					.body(body.replace(" \uc774", "").getBytes(StandardCharsets.ISO_8859_1)).build()));
			assertEquals(OAuthException.Reason.DOCUMENT_MALFORMED, assertThrows(OAuthResponseException.class,
					() -> client.requestClientCredentialsResult(options)).getReason());
			server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200)
					.header("Content-Type", "application/json;charset=utf-16")
					.body(body.getBytes(StandardCharsets.UTF_16)).build()));
			assertEquals(OAuthException.Reason.DOCUMENT_MALFORMED, assertThrows(OAuthResponseException.class,
					() -> client.requestClientCredentialsResult(options)).getReason());
			for (String type : List.of("application/json;charset=utf-8;charset=utf-8", "application/json;charset=",
					"application/json;charset", "text/plain;charset=utf-8")) {
				server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200)
						.header("Content-Type", type).body(body.getBytes(StandardCharsets.UTF_8)).build()));
				assertEquals(OAuthException.Reason.UNEXPECTED_CONTENT_TYPE, assertThrows(OAuthResponseException.class,
						() -> client.requestClientCredentialsResult(options), type).getReason(), type);
			}
		}
	}

	@Test
	void htmlFailureRetainsStatusAndRetryAfterWithoutEchoingBody() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(502)
					.header("Content-Type", "text/html")
					.header("Retry-After", "120")
					.body("<html>private echoed credential</html>").build()));
			OAuthErrorResponseException error = assertThrows(OAuthErrorResponseException.class,
					() -> client(server).requestClientCredentialsResult(TokenRequestOptions.builder().build()));
			assertEquals(502, error.getStatus());
			assertTrue(error.isTemporaryCondition());
			assertEquals(java.time.Duration.ofMinutes(2), error.getRetryAfter().orElseThrow());
			assertTrue(error.getErrorCode().isEmpty());
			assertTrue(!error.toString().contains("private echoed credential"));
			assertEquals(1, server.getHitCount("/token"));
			server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200)
					.header("Content-Type", "text/html").body("<html>not JSON</html>").build()));
			assertEquals(OAuthException.Reason.UNEXPECTED_CONTENT_TYPE,
					assertThrows(OAuthResponseException.class, () -> client(server)
							.requestClientCredentialsResult(TokenRequestOptions.builder().build())).getReason());
		}
	}

	@Test
	void tokenRedirectIsNeverFollowedAndRedirectingClientIsRejected() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(302)
					.header("Location", server.uri("/redirect-target").toString()).build()));
			server.script("/redirect-target", TestHttpsServer.Script.fromResponse(json(200,
					"{\"access_token\":\"wrong\",\"token_type\":\"Bearer\"}")));
			assertEquals(OAuthException.Reason.REDIRECT_NOT_FOLLOWED,
					assertThrows(OAuthResponseException.class, () -> client(server)
							.requestClientCredentialsResult(TokenRequestOptions.builder().build())).getReason());
			assertEquals(1, server.getHitCount("/token"));
			assertEquals(0, server.getHitCount("/redirect-target"));
			AuthorizationServerMetadata metadata = AuthorizationServerMetadata
					.withIssuer(server.getBaseUri().toString())
					.authorizationEndpoint(server.uri("/authorize"))
					.tokenEndpoint(server.uri("/token")).build();
			assertThrows(IllegalArgumentException.class, () -> OAuthClient.withAuthorizationServerMetadata(metadata)
					.clientId("client").clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClientBuilder().followRedirects(HttpClient.Redirect.ALWAYS).build()).build());
		}
	}

	@Test
	void oversizedFixedAndChunkedTokenBodiesAreRejectedBeforeJsonParsing() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			byte[] body = new byte[Limits.HTTP_RESPONSE_BODY_SIZE.getDefaultIntValue() + 1];
			Arrays.fill(body, (byte) 'x');
			OAuthClient client = client(server);
			for (TestHttpsServer.Framing framing : TestHttpsServer.Framing.values()) {
				server.script("/token", TestHttpsServer.Script.fromResponse(TestHttpsServer.Response.withStatus(200)
						.header("Content-Type", "application/json").body(body).framing(framing).build()));
				assertEquals(OAuthException.Reason.TOO_LARGE,
						assertThrows(OAuthResponseException.class, () -> client.requestClientCredentialsResult(
								TokenRequestOptions.builder().build())).getReason());
			}
			assertEquals(2, server.getHitCount("/token"));
		}
	}

	@Test
	void chunkedSlowDripStopsAtTheOverallDeadline() throws Exception {
		try (TestHttpsServer server = TestHttpsServer.start()) {
			server.script("/token", exchange -> {
				var http = exchange.getHttpExchange();
				http.getResponseHeaders().add("Content-Type", "application/json");
				http.sendResponseHeaders(200, 0);
				http.getResponseBody().write("{".getBytes(StandardCharsets.US_ASCII));
				http.getResponseBody().flush();
				exchange.awaitServerClose();
			});
			AuthorizationServerMetadata metadata = AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
					.authorizationEndpoint(server.uri("/authorize"))
					.tokenEndpoint(server.uri("/token")).build();
			OAuthClient client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId("client")
					.clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
					.httpClient(TestTls.httpClient()).requestTimeout(Duration.ofSeconds(1))
					.totalDeadline(Duration.ofSeconds(1)).build();
			assertEquals(OAuthException.Reason.NETWORK_FAILURE,
					assertThrows(OAuthTransportException.class, () -> client.requestClientCredentialsResult(
							TokenRequestOptions.builder().build())).getReason());
			assertEquals(1, server.getHitCount("/token"));
		}
	}

	private static @NonNull OAuthClient client(@NonNull TestHttpsServer server) {
		AuthorizationServerMetadata metadata = AuthorizationServerMetadata.withIssuer(server.getBaseUri().toString())
				.authorizationEndpoint(server.uri("/authorize?existing=1"))
				.tokenEndpoint(server.uri("/token"))
				.build();
		return OAuthClient.withAuthorizationServerMetadata(metadata).clientId("client")
				.clientAuthentication(ClientAuthentication.fromClientSecretBasic("secret"))
				.redirectUri(CALLBACK).scopes(Set.of("client-default"))
				.httpClient(TestTls.httpClient()).build();
	}

	private static TestHttpsServer.@NonNull Response json(int status, @NonNull String body) {
		return TestHttpsServer.Response.withStatus(status).header("Content-Type", "application/json")
				.body(body).build();
	}
}
