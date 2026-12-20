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

package com.revetsec.testkit;

import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwtClaimsSet;
import com.revetsec.oauth.OAuthEndpoint;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static com.revetsec.testkit.TestApplication.ISSUER;
import static com.revetsec.testkit.TestApplication.user;

/**
 * Sends the provider the requests that a well-behaved client never sends, and checks its limits and its silence about
 * secrets.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 */
final class FakeOidcProviderTests {
	private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
	/**
	 * The challenge for {@link #VERIFIER}, both from RFC 7636 appendix B.
	 */
	private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

	private final TestApplication app = new TestApplication();
	private final FakeOidcProvider provider = FakeOidcProvider.withIssuer(ISSUER).clock(this.app.clock())
			.signingAlgorithm(JwsAlgorithm.ED25519).build();

	private static @NonNull Map<@NonNull String, @NonNull String> authorizationParameters() {
		Map<String, String> parameters = new LinkedHashMap<>();
		parameters.put("response_type", "code");
		parameters.put("client_id", "web-app");
		parameters.put("redirect_uri", "https://app.example.com/callback");
		parameters.put("state", "state-value");
		parameters.put("code_challenge", CHALLENGE);
		parameters.put("code_challenge_method", "S256");
		parameters.put("scope", "orders");
		return parameters;
	}

	private static @NonNull URI login(@NonNull Map<@NonNull String, @NonNull String> parameters) {
		return URI.create(ISSUER + "/authorize?" + RequestParameters.toEncodedForm(parameters));
	}

	private @NonNull HttpResponse<@NonNull String> send(HttpRequest.@NonNull Builder request) {
		try {
			return this.provider.getHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
		} catch (IOException | InterruptedException failure) {
			throw new AssertionError(failure);
		}
	}

	private @NonNull HttpResponse<@NonNull String> post(@NonNull String path,
			@NonNull Map<@NonNull String, @NonNull String> form) {
		return send(HttpRequest.newBuilder(URI.create(ISSUER + path))
				.header("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
				.POST(HttpRequest.BodyPublishers.ofString(RequestParameters.toEncodedForm(form))));
	}

	private @NonNull String code() {
		return queryParameter(this.provider.approve(login(authorizationParameters()), user("alice")).getUri(), "code");
	}

	private static @NonNull String queryParameter(@NonNull URI uri, @NonNull String name) {
		return RequestParameters.fromEncodedForm(uri.getRawQuery()).require(name);
	}

	private static @NonNull Map<@NonNull String, @NonNull String> redemption(@NonNull String code) {
		Map<String, String> form = new LinkedHashMap<>();
		form.put("grant_type", "authorization_code");
		form.put("client_id", "web-app");
		form.put("code", code);
		form.put("redirect_uri", "https://app.example.com/callback");
		form.put("code_verifier", VERIFIER);
		return form;
	}

	private static @NonNull String member(@NonNull HttpResponse<@NonNull String> response, @NonNull String name) {
		Matcher matcher = Pattern.compile("\"" + name + "\":\"([^\"]*)\"").matcher(response.body());
		Assertions.assertTrue(matcher.find(), () -> "no member " + name);
		return matcher.group(1);
	}

	// Addresses.

	@Test
	void discoveryIsServedAtEveryStandardAddress() throws Exception {
		FakeOidcProvider tenant = FakeOidcProvider.fromIssuer(ISSUER + "/tenant/");
		List<String> documents = new ArrayList<>();
		for (String address : List.of("/tenant/.well-known/openid-configuration",
				"/.well-known/openid-configuration/tenant", "/.well-known/oauth-authorization-server/tenant"))
			documents.add(tenant.getHttpClient().send(HttpRequest.newBuilder(URI.create(ISSUER + address)).build(),
					HttpResponse.BodyHandlers.ofString()).body());

		Assertions.assertEquals(1, Set.copyOf(documents).size());
		Assertions.assertTrue(documents.get(0).contains("\"issuer\":\"" + ISSUER + "/tenant/\""));
		Assertions.assertTrue(documents.get(0).contains("\"token_endpoint\":\"" + ISSUER + "/tenant/token\""));
		Assertions.assertEquals(ISSUER + "/tenant/", tenant.getIssuer());
	}

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> everyOtherAddressFailsWithoutItsQuery() {
		return Stream.of("https://login.example.com.evil.example/token", "https://login.example.com/tokens",
				"https://login.example.com/token/", "http://login.example.com/token", "https://login.example.com:8443/token",
				"https://accounts.google.com/.well-known/openid-configuration", "https://login.example.com/token?x=1",
				"https://login.example.com/authorize", "https://login.example.com/logout", "https://login.example.com/")
				.map(address -> DynamicTest.dynamicTest(address, () -> {
					String separator = address.contains("?") ? "&" : "?";
					for (String uri : List.of(address, address + separator + "secret=s3cret#private")) {
						IOException failure = Assertions.assertThrows(IOException.class, () -> this.provider.getHttpClient()
								.send(HttpRequest.newBuilder(URI.create(uri)).build(), HttpResponse.BodyHandlers.ofString()));
						Assertions.assertEquals("This fake provider does not answer " + address.replaceAll("\\?.*", "")
								+ ", and nothing was sent.", failure.getMessage());
					}
				}));
	}

	@Test
	void theIssuerMustBeAnHttpsUrl() {
		for (String issuer : List.of("http://login.example.com", "login.example.com", "https:///path", "https://a b",
				"https://user@login.example.com", "https://login.example.com?x=1", "https://login.example.com#x", ""))
			Assertions.assertEquals("The issuer must be an https URL without a query, fragment or user information.",
					Assertions.assertThrows(IllegalArgumentException.class, () -> FakeOidcProvider.withIssuer(issuer))
							.getMessage());
	}

	// The login page.

	@TestFactory
	@NonNull Stream<@NonNull DynamicTest> aBadLoginRequestIsTheTestsFailure() {
		Map<String, String> cases = new LinkedHashMap<>();
		cases.put("response_type=token", "The response_type parameter must be code.");
		cases.put("code_challenge_method=plain", "The code_challenge_method parameter must be S256.");
		cases.put("response_mode=fragment", "The response_mode parameter must be query or form_post.");
		cases.put("redirect_uri=/callback", "The redirect_uri parameter must be an absolute URI without a fragment.");
		cases.put("redirect_uri=https://app.example.com/#x",
				"The redirect_uri parameter must be an absolute URI without a fragment.");
		cases.put("redirect_uri=https://app example", "The redirect_uri parameter is not a URI.");
		cases.put("request_uri=urn:example:unknown", "The request_uri parameter is unknown or already used.");
		for (String name : List.of("response_type", "code_challenge_method", "client_id", "redirect_uri", "state",
				"code_challenge")) {
			cases.put(name + "=", "The request has no " + name + " parameter.");
			cases.put(name, "The request has no " + name + " parameter.");
		}
		return cases.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> {
			Map<String, String> parameters = authorizationParameters();
			String[] change = entry.getKey().split("=", 2);
			if (change.length == 1)
				parameters.remove(change[0]);
			else
				parameters.put(change[0], change[1]);

			Assertions.assertEquals(entry.getValue(), Assertions.assertThrows(IllegalArgumentException.class,
					() -> this.provider.approve(login(parameters), user("alice"))).getMessage());
			Assertions.assertEquals(entry.getValue(), Assertions.assertThrows(IllegalArgumentException.class,
					() -> this.provider.reject(login(parameters), "access_denied")).getMessage());
		}));
	}

	@Test
	void anotherPageARepeatedParameterAndBrokenEncodingAreRefused() {
		String good = login(authorizationParameters()).toString();
		Map<String, String> cases = Map.of(
				good.replace("login.example.com", "other.example.com"),
				"The address is not this provider's login page, https://login.example.com/authorize.",
				ISSUER + "/authorize", "The request has no response_type parameter.",
				good + "&state=secret-state", "The request repeats the state parameter.",
				good + "&x=%zz", "A request parameter is not valid form encoding.");

		cases.forEach((uri, message) -> {
			if (uri.contains("%zz"))
				return; // URI itself refuses this text; the endpoint test below covers it.
			Assertions.assertEquals(message, Assertions.assertThrows(IllegalArgumentException.class,
					() -> this.provider.approve(URI.create(uri), user("alice"))).getMessage());
		});
		Assertions.assertEquals("A request parameter is not valid form encoding.", Assertions.assertThrows(
				IllegalArgumentException.class, () -> RequestParameters.fromEncodedForm("x=%zz")).getMessage());
	}

	@Test
	void aRejectionNeedsAnOAuthErrorCode() {
		URI login = login(authorizationParameters());
		for (String error : List.of("", "a\"b", "a\\b", "café", "a\nb"))
			Assertions.assertThrows(IllegalArgumentException.class, () -> this.provider.reject(login, error));

		URI callback = this.provider.reject(login, "access_denied").getUri();
		Assertions.assertEquals("https://app.example.com/callback?error=access_denied&state=state-value&iss="
				+ "https%3A%2F%2Flogin.example.com", callback.toString());
	}

	@Test
	void aRedirectUriKeepsItsOwnQuery() {
		for (String redirectUri : List.of("https://app.example.com/callback?route=oidc", "https://app.example.com/callback?")) {
			Map<String, String> parameters = authorizationParameters();
			parameters.put("redirect_uri", redirectUri);
			String callback = this.provider.reject(login(parameters), "access_denied").getUri().toString();
			Assertions.assertTrue(callback.startsWith(redirectUri + (redirectUri.endsWith("?") ? "" : "&") + "error="));
		}
	}

	// The token endpoint.

	@Test
	void aCodeIsRedeemedOnceWithItsOwnClientRedirectAndVerifier() {
		HttpResponse<String> success = post("/token", redemption(code()));
		Assertions.assertEquals(200, success.statusCode());
		Assertions.assertEquals("no-store", success.headers().firstValue("Cache-Control").orElseThrow());
		Assertions.assertEquals("application/json", success.headers().firstValue("Content-Type").orElseThrow());
		Assertions.assertFalse(success.body().contains("id_token"), "openid was not requested");

		for (String changed : List.of("client_id", "redirect_uri", "code_verifier")) {
			String code = code();
			Map<String, String> wrong = redemption(code);
			wrong.put(changed, "https://wrong.example.com");
			assertError(400, "invalid_grant", post("/token", wrong));
			assertError(400, "invalid_grant", post("/token", redemption(code)));
		}
		assertError(400, "invalid_grant", post("/token", redemption("unknown")));
	}

	@Test
	void aRefreshTokenBelongsToItsClientAndIsUsedOnce() {
		String first = member(post("/token", redemption(code())), "refresh_token");
		Map<String, String> refresh = new LinkedHashMap<>(Map.of("grant_type", "refresh_token", "client_id", "web-app",
				"refresh_token", first));

		String second = member(post("/token", refresh), "refresh_token");
		Assertions.assertNotEquals(first, second);
		assertError(400, "invalid_grant", post("/token", refresh));
		refresh.put("refresh_token", second);
		refresh.put("client_id", "other-app");
		assertError(400, "invalid_grant", post("/token", refresh));
	}

	@Test
	void aMalformedEndpointRequestGetsAnOAuthError() {
		assertError(401, "invalid_client", post("/token", Map.of("grant_type", "client_credentials")));
		assertError(400, "invalid_request", post("/token", Map.of("client_id", "web-app")));
		assertError(400, "unsupported_grant_type", post("/token", Map.of("client_id", "web-app", "grant_type", "password")));
		assertError(400, "invalid_request", post("/introspect", Map.of()));
		assertError(400, "invalid_request", post("/revoke", Map.of()));
		assertError(400, "invalid_request", post("/par", Map.of("client_id", "web-app", "request_uri", "urn:x")));
		for (String body : List.of("client_id=a&client_id=b&grant_type=client_credentials", "client_id=%zz"))
			assertError(400, "invalid_request", send(HttpRequest.newBuilder(URI.create(ISSUER + "/token"))
					.header("Content-Type", "application/x-www-form-urlencoded")
					.POST(HttpRequest.BodyPublishers.ofString(body))));
		assertError(400, "invalid_request", send(HttpRequest.newBuilder(URI.create(ISSUER + "/token"))
				.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString("{}"))));
		for (String authorization : List.of("Basic !", "Basic " + Base64.getEncoder()
				.encodeToString(":secret".getBytes(StandardCharsets.UTF_8)), "Bearer token"))
			assertError(401, "invalid_client", send(HttpRequest.newBuilder(URI.create(ISSUER + "/token"))
					.header("Content-Type", "application/x-www-form-urlencoded").header("Authorization", authorization)
					.POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials"))));

		HttpResponse<String> wrongMethod = send(HttpRequest.newBuilder(URI.create(ISSUER + "/token")));
		assertError(405, "invalid_request", wrongMethod);
		Assertions.assertEquals("POST", wrongMethod.headers().firstValue("Allow").orElseThrow());
	}

	private static void assertError(@NonNull Integer status, @NonNull String error,
			@NonNull HttpResponse<@NonNull String> response) {
		Assertions.assertEquals("{\"error\":\"" + error + "\"}", response.body());
		Assertions.assertEquals(status, response.statusCode());
	}

	@Test
	void userInfoNeedsAnAccessTokenFromAnOpenIdSignIn() {
		HttpResponse<String> missing = send(HttpRequest.newBuilder(URI.create(ISSUER + "/userinfo")));
		assertError(401, "invalid_token", missing);
		Assertions.assertEquals("Bearer error=\"invalid_token\"",
				missing.headers().firstValue("WWW-Authenticate").orElseThrow());

		Map<String, Integer> cases = Map.of(this.provider.issueAccessToken(user("alice")), 401,
				member(post("/token", redemption(code())), "access_token"), 403, "unknown", 401);
		cases.forEach((token, status) -> Assertions.assertEquals(status, send(HttpRequest.newBuilder(
				URI.create(ISSUER + "/userinfo")).header("Authorization", "Bearer " + token)).statusCode()));
	}

	@Test
	void revokingARefreshTokenEndsTheAccessTokensOfItsGrant() {
		HttpResponse<String> tokens = post("/token", redemption(code()));
		String unrelated = this.provider.issueAccessToken(user("bob"));
		String accessToken = member(tokens, "access_token");
		Assertions.assertTrue(isActive(accessToken));

		Assertions.assertEquals(200, post("/revoke", Map.of("token", member(tokens, "refresh_token"))).statusCode());

		Assertions.assertFalse(isActive(accessToken));
		Assertions.assertTrue(isActive(unrelated));
		Assertions.assertEquals(200, post("/revoke", Map.of("token", "unknown")).statusCode());
	}

	private boolean isActive(@NonNull String token) {
		return post("/introspect", Map.of("token", token)).body().contains("\"active\":true");
	}

	// Failures a test asks for.

	@Test
	void failuresApplyToOneEndpointUntilRestored() {
		this.provider.failRequests(OAuthEndpoint.TOKEN, 503, "temporarily_unavailable");
		assertError(503, "temporarily_unavailable", post("/token", redemption(code())));
		Assertions.assertEquals(200, post("/introspect", Map.of("token", "x")).statusCode());

		this.provider.disconnect(OAuthEndpoint.TOKEN);
		Assertions.assertEquals("The test disconnected the TOKEN endpoint.", Assertions.assertThrows(
				ConnectException.class, () -> this.provider.getHttpClient().send(HttpRequest.newBuilder(
						URI.create(ISSUER + "/token")).build(), HttpResponse.BodyHandlers.ofString())).getMessage());

		this.provider.restore();
		Assertions.assertEquals(200, post("/token", redemption(code())).statusCode());
	}

	@Test
	void aFailureNeedsAnEndpointAStatusAndACode() {
		for (OAuthEndpoint endpoint : List.of(OAuthEndpoint.AUTHORIZATION, OAuthEndpoint.END_SESSION,
				OAuthEndpoint.DEVICE_AUTHORIZATION)) {
			Assertions.assertThrows(IllegalArgumentException.class, () -> this.provider.disconnect(endpoint));
			Assertions.assertThrows(IllegalArgumentException.class,
					() -> this.provider.failRequests(endpoint, 500, "server_error"));
		}
		for (Integer status : List.of(200, 302, 399, 600))
			Assertions.assertThrows(IllegalArgumentException.class,
					() -> this.provider.failRequests(OAuthEndpoint.TOKEN, status, "server_error"));
		Assertions.assertThrows(IllegalArgumentException.class,
				() -> this.provider.failRequests(OAuthEndpoint.TOKEN, 500, ""));
	}

	// Keys, redaction, limits and threads.

	@Test
	void everyProviderHasItsOwnKey() throws Exception {
		List<String> keySets = new ArrayList<>();
		for (int count = 0; count < 3; count++)
			keySets.add(FakeOidcProvider.withIssuer(ISSUER).signingAlgorithm(JwsAlgorithm.ES256).build().getHttpClient()
					.send(HttpRequest.newBuilder(URI.create(ISSUER + "/jwks")).build(), HttpResponse.BodyHandlers.ofString())
					.body());

		Assertions.assertEquals(3, Set.copyOf(keySets).size());
		Assertions.assertTrue(keySets.stream().noneMatch(keys -> keys.contains("\"d\"")), "no private member");
	}

	@Test
	void nothingIsSharedBetweenProvidersThroughStaticState() throws Exception {
		Set<Class<?>> immutable = Set.of(Integer.class, String.class, Duration.class, int.class, long.class);
		List<Class<?>> types = new ArrayList<>(List.of(FakeOidcCallback.class, InMemoryHttpClient.class,
				ProviderKeys.class, RequestParameters.class, FakeOidcProvider.class));
		for (int index = 0; index < types.size(); index++)
			types.addAll(List.of(types.get(index).getDeclaredClasses()));

		for (Class<?> type : types)
			for (Field field : type.getDeclaredFields())
				if (Modifier.isStatic(field.getModifiers()) && !field.isSynthetic() && !field.isEnumConstant()
						&& !immutable.contains(field.getType())) {
					Assertions.assertTrue(Modifier.isFinal(field.getModifiers()), field::toString);
					field.setAccessible(true);
					Object value = field.get(null);
					if (value instanceof Set<?> set)
						Assertions.assertThrows(UnsupportedOperationException.class, set::clear, field::toString);
					else if (value instanceof Map<?, ?> map)
						Assertions.assertThrows(UnsupportedOperationException.class, map::clear, field::toString);
					else
						Assertions.assertEquals("Outage", field.getType().getSimpleName(), field::toString);
				}
	}

	@Test
	void algorithmsWithoutASigningKeyPairAreRefused() {
		for (JwsAlgorithm algorithm : List.of(JwsAlgorithm.HS256, JwsAlgorithm.HS384, JwsAlgorithm.HS512,
				JwsAlgorithm.ES512, JwsAlgorithm.EDDSA))
			Assertions.assertThrows(IllegalArgumentException.class,
					() -> FakeOidcProvider.withIssuer(ISSUER).signingAlgorithm(algorithm));
	}

	@Test
	void descriptionsShowNoAddressUserCodeOrToken() {
		FakeOidcCallback callback = this.provider.approve(login(authorizationParameters()), user("alice"));

		Assertions.assertEquals("FakeOidcCallback{<redacted>}", callback.toString());
		Assertions.assertEquals("FakeOidcProvider{issuer=https://login.example.com, state=<redacted>}",
				this.provider.toString());
		Assertions.assertEquals("InMemoryHttpClient{}", this.provider.getHttpClient().toString());
		Assertions.assertSame(this.provider.getHttpClient(), this.provider.getHttpClient());
	}

	@Test
	void unusedCodesAndPushedRequestsAreLimited() {
		URI login = login(authorizationParameters());
		for (int count = 0; count < FakeOidcProvider.MAXIMUM_GRANTS; count++) {
			Assertions.assertNotNull(this.provider.approve(login, user("alice")));
			Assertions.assertEquals(201, post("/par", authorizationParameters()).statusCode());
		}

		Assertions.assertEquals("This fake provider already holds 10000 unused codes. Use one provider per test.",
				Assertions.assertThrows(IllegalStateException.class, () -> this.provider.approve(login, user("alice")))
						.getMessage());
		IOException failure = Assertions.assertThrows(IOException.class, () -> this.provider.getHttpClient().send(
				HttpRequest.newBuilder(URI.create(ISSUER + "/par")).header("Content-Type",
						"application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString("client_id=a")).build(),
				HttpResponse.BodyHandlers.ofString()));
		Assertions.assertEquals("This fake provider already holds 10000 unused pushed requests. Use one provider per test.",
				failure.getMessage());
	}

	@Test
	void unexpiredAccessTokensAndRefreshTokensAreLimited() {
		JwtClaimsSet claims = user("alice");
		String first = this.provider.issueAccessToken(JwtClaimsSet.builder().subject("alice")
				.notBefore(TestApplication.START.plusSeconds(60)).build());
		for (int count = 1; count < FakeOidcProvider.MAXIMUM_GRANTS; count++)
			Assertions.assertNotNull(this.provider.issueAccessToken(claims));
		Assertions.assertEquals("This fake provider already holds 10000 unexpired access tokens. Use one provider per test.",
				Assertions.assertThrows(IllegalStateException.class, () -> this.provider.issueAccessToken(claims))
						.getMessage());
		this.app.advance(Duration.ofMinutes(1));
		Assertions.assertTrue(isActive(first), "a full provider drops nothing that is valid now or later");

		this.app.advance(Duration.ofMinutes(10));
		for (int count = 0; count < FakeOidcProvider.MAXIMUM_GRANTS; count++)
			Assertions.assertEquals(200, post("/token", redemption(code())).statusCode());
		this.app.advance(Duration.ofMinutes(10));
		IOException failure = Assertions.assertThrows(IOException.class, () -> this.provider.getHttpClient().send(
				HttpRequest.newBuilder(URI.create(ISSUER + "/token")).header("Content-Type",
						"application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(
								RequestParameters.toEncodedForm(redemption(code())))).build(),
				HttpResponse.BodyHandlers.ofString()));
		Assertions.assertEquals("This fake provider already holds 10000 refresh tokens. Use one provider per test.",
				failure.getMessage());
	}

	@Test
	void oneOfManyThreadsRedeemsACode() throws Exception {
		int threads = 16;
		Map<String, String> form = redemption(code());
		CountDownLatch start = new CountDownLatch(1);
		ExecutorService executor = Executors.newFixedThreadPool(threads);
		try {
			List<Future<Integer>> statuses = new ArrayList<>();
			for (int count = 0; count < threads; count++)
				statuses.add(executor.submit(() -> {
					start.await();
					return post("/token", form).statusCode();
				}));
			start.countDown();
			int winners = 0;
			for (Future<Integer> status : statuses)
				if (status.get() == 200)
					winners++;
			Assertions.assertEquals(1, winners);
		} finally {
			executor.shutdownNow();
		}
	}

	@Test
	void claimsThatAreTooLargeToSignFailWhereTheTokenIsIssued() {
		JwtClaimsSet huge = JwtClaimsSet.builder().subject("alice").claim("x", "x".repeat(100_000)).build();

		Assertions.assertThrows(IllegalArgumentException.class, () -> this.provider.issueAccessToken(huge));
		Assertions.assertThrows(IllegalArgumentException.class, () -> this.provider.issueLogoutToken(huge));
	}
}
