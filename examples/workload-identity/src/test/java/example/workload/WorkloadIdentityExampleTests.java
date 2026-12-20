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

package example.workload;

import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwksPublisher;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.jose.JwtSigningHeader;
import com.revetsec.jose.JwtType;
import com.revetsec.jose.PublishedJwk;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.oauth.AccessTokenAcquisitionResult;
import com.revetsec.oauth.AuthorizationServerMetadata;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.oauth.ClientAssertionProvider;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.ClientCredentialsTokenSource;
import com.revetsec.oauth.JwtAccessTokenValidator;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthConfigurationException;
import com.revetsec.oauth.OAuthEndpointError;
import com.revetsec.oauth.OAuthException;
import com.sun.net.httpserver.HttpServer;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Runs the recipes against a loopback server that records what it receives. */
final class WorkloadIdentityExampleTests {
	private static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
	private static final String AUDIENCE = "api://AzureADTokenExchange";
	private static final String API = "https://orders.example";

	@Test void eachTokenRequestReadsTheCurrentFile(@TempDir @NonNull Path directory) throws Exception {
		try (Server server = new Server()) {
			Path file = directory.resolve("token");
			ClientAssertionProvider identity = WorkloadIdentityExample.identity(Map.of("AZURE_FEDERATED_TOKEN_FILE", file.toString()), AUDIENCE);
			Files.writeString(file, assertion("first", AUDIENCE) + "\n");
			ClientCredentialsTokenSource source = source(server, identity);
			assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult());
			Files.writeString(file, assertion("second", AUDIENCE));
			assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source.getAccessTokenResult());
			assertEquals(1, server.forms.size(), "a cached access token needs no assertion");
			assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source(server, identity).getAccessTokenResult());
			assertEquals(assertion("first", AUDIENCE), server.forms.get(0).get("client_assertion"));
			assertEquals(assertion("second", AUDIENCE), server.forms.get(1).get("client_assertion"));
			assertFalse(server.forms.get(0).containsKey("client_secret"));
		}
	}

	@Test void aTokenForAnotherServiceIsNotSent(@TempDir @NonNull Path directory) throws Exception {
		try (Server server = new Server()) {
			Path file = Files.writeString(directory.resolve("token"), assertion("pod", "https://kubernetes.default.svc"));
			ClientCredentialsTokenSource source = source(server, WorkloadIdentityExample.identity(Map.of("CLIENT_ASSERTION_FILE", file.toString()), AUDIENCE));
			assertEquals(OAuthException.Reason.CLIENT_ASSERTION_AUDIENCE_MISMATCH,
					assertThrows(OAuthConfigurationException.class, source::getAccessTokenResult).getReason());
			assertEquals(List.of(), server.forms);
		}
	}

	@Test void theGitHubRunnerIsAskedForTheConfiguredAudience() throws Exception {
		try (Server server = new Server()) {
			ClientAssertionProvider identity = WorkloadIdentityExample.identity(Map.of("ACTIONS_ID_TOKEN_REQUEST_URL", server.uri("/runner?api-version=2.0").toString(),
					"ACTIONS_ID_TOKEN_REQUEST_TOKEN", "TEST-ONLY-request"), AUDIENCE);
			server.runner = "{\"count\":1,\"value\":\"" + assertion("job", AUDIENCE) + "\"}";
			assertInstanceOf(AccessTokenAcquisitionResult.Succeeded.class, source(server, identity).getAccessTokenResult());
			assertEquals(List.of("api-version=2.0&audience=api%3A%2F%2FAzureADTokenExchange Bearer TEST-ONLY-request"), server.runnerRequests);
			assertEquals(assertion("job", AUDIENCE), server.forms.get(0).get("client_assertion"));
			server.runner = "{\"message\":\"denied\"}";
			assertEquals(OAuthException.Reason.CLIENT_ASSERTION_UNAVAILABLE,
					assertThrows(OAuthConfigurationException.class, source(server, identity)::getAccessTokenResult).getReason());
			assertEquals(1, server.forms.size());
		}
	}

	@Test void aProcessWithoutAPlatformIdentityIsAConfigurationError() {
		assertThrows(IllegalArgumentException.class, () -> WorkloadIdentityExample.identity(Map.of("ACTIONS_ID_TOKEN_REQUEST_URL", "http://127.0.0.1/"), AUDIENCE));
	}

	@Test void onlyAnAcceptedCallerTokenIsPresentedOnBehalfOfItsUser() throws Exception {
		KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
		try (Server server = new Server()) {
			DownstreamTokens downstream = downstream(server, keys);
			String mine = accessToken(keys, API);
			DownstreamTokens.Issued issued = assertInstanceOf(DownstreamTokens.Issued.class, downstream.forCaller(bearer(mine)));
			assertEquals("TEST-ONLY-issued", issued.token().getValue());
			Map<String, String> form = server.forms.get(0);
			assertEquals("urn:ietf:params:oauth:grant-type:jwt-bearer", form.get("grant_type"));
			assertEquals(mine, form.get("assertion"));
			assertEquals("on_behalf_of", form.get("requested_token_use"));
			assertEquals("https://graph.microsoft.com/User.Read", form.get("scope"));
			// A genuine token that was issued for another API.
			assertInstanceOf(DownstreamTokens.Unauthorized.class, downstream.forCaller(bearer(accessToken(keys, "https://payroll.example"))));
			assertEquals(1, server.forms.size());
		}
	}

	@Test void aClaimsChallengeBecomesAHeaderAndOtherErrorsDoNot() throws Exception {
		KeyPair keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
		try (Server server = new Server()) {
			DownstreamTokens downstream = downstream(server, keys);
			String claims = "{\"access_token\":{\"polids\":{\"essential\":true}}}";
			server.status = 400;
			server.token = "{\"error\":\"interaction_required\",\"claims\":\"" + claims.replace("\"", "\\\"") + "\"}";
			DownstreamTokens.SignInAgain again = assertInstanceOf(DownstreamTokens.SignInAgain.class, downstream.forCaller(bearer(accessToken(keys, API))));
			assertEquals("Bearer error=\"insufficient_claims\", claims=\"" + Base64.getEncoder().encodeToString(claims.getBytes(StandardCharsets.US_ASCII)) + "\"",
					again.wwwAuthenticate());
			server.token = "{\"error\":\"invalid_grant\"}";
			assertEquals(OAuthEndpointError.INVALID_GRANT, assertInstanceOf(DownstreamTokens.Refused.class,
					downstream.forCaller(bearer(accessToken(keys, API)))).error());
		}
	}

	private static @NonNull ClientCredentialsTokenSource source(@NonNull Server server, @NonNull ClientAssertionProvider identity) {
		return WorkloadIdentityExample.tokenSource(server.client(), "client", identity, AUDIENCE, Set.of("https://graph.microsoft.com/.default"));
	}

	private static @NonNull DownstreamTokens downstream(@NonNull Server server, @NonNull KeyPair keys) {
		JwksPublisher published = JwksPublisher.fromKeys(List.of(PublishedJwk.withPublicKey(keys.getPublic()).algorithm(JwsAlgorithm.ED25519).keyId("key").build()));
		Jwks jwks = assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult(published.toJson())).getJwks();
		JwtAccessTokenValidator validator = JwtAccessTokenValidator.withIssuer("https://issuer.example").expectedAudiences(Set.of(API))
				.allowedAlgorithms(Set.of(JwsAlgorithm.ED25519)).jwksSource(StaticJwksSource.fromJwks(jwks)).clock(CLOCK).build();
		OAuthClient client = server.client().clientId("client")
				.clientAuthentication(ClientAuthentication.fromClientAssertion(budget -> assertion("pod", AUDIENCE), AUDIENCE)).build();
		return new DownstreamTokens(validator, client, Set.of("https://graph.microsoft.com/User.Read"));
	}

	private static @NonNull String accessToken(@NonNull KeyPair keys, @NonNull String audience) {
		return JwsSigner.fromEd25519KeyPair(keys.getPrivate(), keys.getPublic()).fromHeaderAndClaims(
				JwtSigningHeader.withType(JwtType.ACCESS_TOKEN).keyId("key").build(),
				JwtClaimsSet.builder().issuer("https://issuer.example").subject("user").audiences(List.of(audience)).jwtId("id").claim("client_id", "web")
						.issuedAt(NOW).expiresAt(NOW.plusSeconds(300)).build());
	}

	private static @NonNull BearerToken bearer(@NonNull String token) {
		return assertInstanceOf(BearerTokenResult.Present.class, BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + token))).getToken();
	}

	/** A platform token: the client reads its audience and expiry, and only the authorization server can check its signature. */
	private static @NonNull String assertion(@NonNull String subject, @NonNull String audience) {
		return encode("{\"alg\":\"RS256\"}") + "." + encode("{\"sub\":\"" + subject + "\",\"aud\":\"" + audience + "\",\"exp\":"
				+ NOW.plusSeconds(3600).getEpochSecond() + "}") + ".c2lnbmF0dXJl";
	}

	private static @NonNull String encode(@NonNull String text) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
	}

	private static final class Server implements AutoCloseable {
		final @NonNull HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		final @NonNull List<@NonNull Map<@NonNull String, @NonNull String>> forms = java.util.Collections.synchronizedList(new ArrayList<>());
		final @NonNull List<@NonNull String> runnerRequests = java.util.Collections.synchronizedList(new ArrayList<>());
		volatile int status = 200;
		volatile @NonNull String token = "{\"access_token\":\"TEST-ONLY-issued\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
		volatile @NonNull String runner = "{}";

		Server() throws java.io.IOException {
			this.http.createContext("/token", exchange -> {
				Map<String, String> form = new java.util.HashMap<>();
				for (String field : new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8).split("&")) {
					String[] pair = field.split("=", 2);
					form.put(URLDecoder.decode(pair[0], StandardCharsets.UTF_8), URLDecoder.decode(pair[1], StandardCharsets.UTF_8));
				}
				this.forms.add(form);
				answer(exchange, this.status, this.token);
			});
			this.http.createContext("/runner", exchange -> {
				this.runnerRequests.add(exchange.getRequestURI().getRawQuery() + " " + exchange.getRequestHeaders().getFirst("Authorization"));
				answer(exchange, 200, this.runner);
			});
			this.http.start();
		}

		private static void answer(com.sun.net.httpserver.@NonNull HttpExchange exchange, int status, @NonNull String json) throws java.io.IOException {
			byte[] body = json.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().set("Content-Type", "application/json");
			exchange.sendResponseHeaders(status, body.length);
			try (exchange) { exchange.getResponseBody().write(body); }
		}

		@NonNull URI uri(@NonNull String path) { return URI.create("http://127.0.0.1:" + this.http.getAddress().getPort() + path); }

		OAuthClient.@NonNull Builder client() {
			return OAuthClient.withAuthorizationServerMetadata(AuthorizationServerMetadata.withIssuer(uri("").toString())
					.authorizationEndpoint(uri("/authorize")).tokenEndpoint(uri("/token"))
					.tokenEndpointAuthMethodsSupported(Set.of("private_key_jwt")).build())
					.allowInsecureLoopback(true).requestTimeout(Duration.ofSeconds(5)).clock(CLOCK);
		}

		@Override public void close() { this.http.stop(0); }
	}
}
