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
package com.revetsec.oauth.server;

import com.revetsec.BrowserBinding;
import com.revetsec.json.JsonObject;
import com.revetsec.testing.TestJwk;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.CHALLENGE;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.ISSUER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.NOW;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.REDIRECT;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.RESOURCE;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.VERIFIER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.client;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.encode;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.form;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.resources;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static com.revetsec.oauth.server.OAuthServerException.Reason.INVALID_CLIENT;
import static com.revetsec.oauth.server.OAuthServerException.Reason.MALFORMED_REQUEST;
import static com.revetsec.oauth.server.OAuthServerException.Reason.UNKNOWN_CLIENT;
import static org.junit.jupiter.api.Assertions.*;

/** How a client proves itself at each endpoint, through the public engine. */
final class OAuthServerClientMethodTests {
	private static final @NonNull String SECRET = "s&cret=%+ €:end";
	private final @NonNull OAuthAtomicStoreFixture store = new OAuthAtomicStoreFixture(NOW);
	private final @NonNull List<byte @NonNull []> offered = new ArrayList<>();
	private final @NonNull List<@NonNull String> lookups = new ArrayList<>();
	private @NonNull OAuthServerClientRegistration client = confidential();
	private final @NonNull OAuthAuthorizationServer server = OAuthAuthorizationServer.withIssuer(ISSUER)
			.authorizationEndpoint(URI.create(ISSUER + "/authorize")).tokenEndpoint(URI.create(ISSUER + "/token")).jwksEndpoint(URI.create(ISSUER + "/jwks"))
			.revocationEndpoint(URI.create(ISSUER + "/revoke")).introspectionEndpoint(URI.create(ISSUER + "/introspect"))
			.clientRepository((id, budget) -> { this.lookups.add(id); return id.equals("client") ? Optional.of(this.client) : Optional.empty(); })
			.store(this.store).stateSealer(OAuthIssuerEngineFixture.sealer()).resources(resources()).clock(Clock.fixed(NOW, java.time.ZoneOffset.UTC)).refreshTokensEnabled(true)
			.signingKeys(OAuthIssuerKeyProvider.fromSnapshot(OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("key",
					TestJwk.Fixture.IDP_SIGNING_RSA_2048.getPrivateKey(), TestJwk.Fixture.IDP_SIGNING_RSA_2048.getPublicKey())).generation("g1").publishedAt(NOW.minusSeconds(120)).build()))
			.grantPolicy((context, budget) -> OAuthAuthorizationDecision.withSubject(context.getSubject())
					.authorizedScopesByResource(context.getAuthorizedScopesByResource()).refreshTokenPermitted(context.isRefreshTokenPermitted()).build()).build();
	OAuthServerClientMethodTests() {
		assertEquals(OAuthStoreCommitStatus.COMMITTED, this.server.initializeFreshIssuer().getStatus()); this.server.establishNewSubject("subject");
	}
	private @NonNull OAuthServerClientRegistration confidential() {
		return client(null).authentication(OAuthServerClientAuthentication.fromClientSecretVerifier((id, secret, budget) -> {
			this.offered.add(secret); boolean right = Arrays.equals(secret, SECRET.getBytes(StandardCharsets.UTF_8));
			Arrays.fill(secret, (byte) 1); // A verifier may overwrite what it was given without spoiling a later attempt.
			return right;
		})).build();
	}
	private static byte @NonNull [] bytes(@NonNull String text) { return text.getBytes(StandardCharsets.UTF_8); }
	private static @NonNull String basic(@NonNull String secret) {
		return "Basic " + Base64.getEncoder().encodeToString(bytes("client:" + encode(secret)));
	}
	private static @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers(@Nullable String authorization) {
		Map<String, List<String>> headers = new LinkedHashMap<>(Map.of("Content-Type", List.of("application/x-www-form-urlencoded")));
		if (authorization != null) headers.put("Authorization", List.of(authorization)); return headers;
	}
	private @NonNull String code() {
		BrowserBinding browser = BrowserBinding.fresh();
		String query = form(Map.of("client_id", "client", "response_type", "code", "redirect_uri", REDIRECT, "resource", RESOURCE,
				"code_challenge", CHALLENGE, "code_challenge_method", "S256", "state", "state"));
		OAuthServerInteraction interaction = assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,
				this.server.beginAuthorizationResult("GET", query, new byte[0], Map.of(), browser)).getInteraction();
		String location = assertInstanceOf(OAuthAuthorizationResult.Completed.class, this.server.completeAuthorizationResult(interaction.getInteractionValue(), browser,
				OAuthAuthorizationDecision.withSubject("subject").authorizedScopesByResource(Map.of(RESOURCE, Set.of("read"))).refreshTokenPermitted(true).build()))
				.getResponse().getLocationWithCredentials().orElseThrow().toString();
		this.lookups.clear();
		return location.substring(location.indexOf("code=") + 5, location.indexOf("&state="));
	}
	private static @NonNull String codeForm(@NonNull String code) {
		return form(Map.of("grant_type", "authorization_code", "client_id", "client", "code", code, "code_verifier", VERIFIER, "resource", RESOURCE));
	}
	private @NonNull OAuthTokenResult token(@NonNull String form, @Nullable String authorization) {
		return this.server.tokenResult("POST", null, bytes(form), headers(authorization));
	}
	private static @NonNull JsonObject succeeded(@NonNull OAuthTokenResult result) {
		return OAuthStoreRecordCodecV2.parse(new String(assertInstanceOf(OAuthTokenResult.Succeeded.class, result).getResponse().toHttpBodyWithCredentials(), StandardCharsets.UTF_8), 65536);
	}
	private static void rejected(OAuthServerException.@NonNull Reason reason, int status, @NonNull OAuthTokenResult result) {
		OAuthTokenResult.Rejected rejected = assertInstanceOf(OAuthTokenResult.Rejected.class, result);
		assertEquals(reason, rejected.getReason()); assertEquals(status, rejected.getResponse().getStatusCode());
		assertEquals(reason == MALFORMED_REQUEST ? "{\"error\":\"invalid_request\"}" : "{\"error\":\"invalid_client\"}",
				new String(rejected.getResponse().toHttpBodyWithCredentials(), StandardCharsets.UTF_8));
		// RFC 6749 section 5.2 asks for a challenge only when the client used the Authorization header.
		assertEquals(status == 401, rejected.getResponse().getHeaders().containsKey("WWW-Authenticate"));
	}

	@Test void secretFromTheFormBodyWorksAtTheTokenAndRevocationEndpoints() {
		JsonObject tokens = succeeded(token(codeForm(code()) + "&client_secret=" + encode(SECRET), null));
		String refresh = text(tokens, "refresh_token");
		tokens = succeeded(token(form(Map.of("grant_type", "refresh_token", "client_id", "client", "refresh_token", refresh, "resource", RESOURCE)) + "&client%5Fsecret=" + encode(SECRET), null));
		this.offered.clear();
		assertInstanceOf(OAuthRevocationResult.Succeeded.class, this.server.revokeResult("POST", null,
				bytes("client_secret=" + encode(SECRET) + "&" + form(Map.of("client_id", "client", "token", text(tokens, "access_token")))), headers(null)));
		assertEquals(1, this.offered.size());
	}
	@Test void headerAndBodyAreTheSameMethodSoAClientMayChangeBetweenThem() {
		String refresh = text(succeeded(token(codeForm(code()), basic(SECRET))), "refresh_token");
		String body = form(Map.of("grant_type", "refresh_token", "client_id", "client", "refresh_token", refresh, "resource", RESOURCE));
		refresh = text(succeeded(token(body + "&client_secret=" + encode(SECRET), null)), "refresh_token");
		succeeded(token(form(Map.of("grant_type", "refresh_token", "refresh_token", refresh, "resource", RESOURCE)), basic(SECRET)));
	}
	@Test void wrongOrMissingSecretChangesNothing() {
		String form = codeForm(code()); int commits = this.store.commits;
		rejected(INVALID_CLIENT, 400, token(form + "&client_secret=wrong", null));
		rejected(INVALID_CLIENT, 400, token(form, null));
		rejected(INVALID_CLIENT, 401, token(form, basic("wrong")));
		// Only the application learns that the ID is unknown. The response is the one for a wrong secret.
		rejected(UNKNOWN_CLIENT, 400, token(form.replace("client_id=client", "client_id=nobody") + "&client_secret=" + encode(SECRET), null));
		assertEquals(commits, this.store.commits);
		succeeded(token(form + "&client_secret=" + encode(SECRET), null));
	}
	@Test void publicClientThatSendsASecretIsRefused() {
		this.client = client(null).build(); String form = codeForm(code());
		rejected(INVALID_CLIENT, 400, token(form + "&client_secret=anything", null)); succeeded(token(form, null));
	}
	/** RFC 6749 section 2.3: one method in one request. The answer comes before any lookup, so it tells nothing about a secret. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> moreThanOneMethodIsRefusedBeforeTheClientIsLookedUp() {
		String secret = "&client_secret=" + encode(SECRET), assertion = "&client_assertion=header.payload.signature&client_assertion_type=" + encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
		return Stream.of(Map.entry(secret, basic(SECRET)), Map.entry(secret, basic("wrong")), Map.entry(secret, "Bearer token"),
				Map.entry(assertion, basic(SECRET)), Map.entry(assertion + secret, "")).map(methods -> DynamicTest.dynamicTest(methods.getKey() + " " + methods.getValue(), () -> {
			var test = new OAuthServerClientMethodTests(); String form = codeForm(test.code()); int reads = test.store.reads;
			rejected(MALFORMED_REQUEST, 400, test.token(form + methods.getKey(), methods.getValue().isEmpty() ? null : methods.getValue()));
			assertEquals(List.of(), test.lookups); assertEquals(List.of(), test.offered); assertEquals(reads, test.store.reads);
		}));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> secretThatIsNotOneClearValueIsRefusedBeforeTheClientIsLookedUp() {
		return Stream.of("&client_secret=", "&client_secret", "&client_secret=" + encode(SECRET) + "&client_secret=" + encode(SECRET),
				"&client_secret=one&client%5fsecret=two", "&client_secret=%C3", "&client_secret=%zz", "&client_secret=%2", "&client_secret=€").map(secret -> DynamicTest.dynamicTest(secret, () -> {
			var test = new OAuthServerClientMethodTests(); String form = codeForm(test.code());
			rejected(MALFORMED_REQUEST, 400, test.token(form + secret, null)); assertEquals(List.of(), test.lookups); assertEquals(List.of(), test.offered);
		}));
	}
	@Test void secretIsNeverReadFromTheQueryOrAtIntrospection() {
		String form = codeForm(code()), secret = "client_secret=" + encode(SECRET);
		rejected(MALFORMED_REQUEST, 400, this.server.tokenResult("POST", secret, bytes(form), headers(null)));
		for (String authorization : Arrays.asList(null, basic(SECRET))) {
			OAuthIntrospectionResult.Rejected rejected = assertInstanceOf(OAuthIntrospectionResult.Rejected.class,
					this.server.introspectionResult("POST", null, bytes("token=x&client_id=client&" + secret), headers(authorization)));
			assertEquals(MALFORMED_REQUEST, rejected.getReason());
		}
		assertEquals(List.of(), this.lookups); assertEquals(List.of(), this.offered);
	}
	@Test void clientAssertionIsNotAcceptedByDefaultAndNeverCountsAsNoCredential() {
		this.client = client(null).build(); String form = codeForm(code());
		rejected(INVALID_CLIENT, 400, token(form + "&client_assertion=header.payload.signature&client_assertion_type=" + encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"), null));
		succeeded(token(form, null));
	}
	/** Every attempt after a store conflict asks again who the client is, with the secret as it arrived. */
	@Test void eachAttemptChecksTheClientAgainWithAnUntouchedCopyOfTheSecret() {
		String form = codeForm(code()); this.offered.clear(); this.store.conflicts = 2;
		byte[] body = bytes(form + "&client_secret=" + encode(SECRET)), sent = body.clone();
		succeeded(this.server.tokenResult("POST", null, body, headers(null)));
		assertEquals(3, this.offered.size()); assertEquals(3, this.lookups.size());
		assertEquals(3, this.offered.stream().map(System::identityHashCode).distinct().count());
		// The engine overwrites every copy after its check. The caller's own array stays as it was.
		for (byte[] copy : this.offered) assertArrayEquals(new byte[copy.length], copy);
		assertArrayEquals(sent, body);
		this.store.beforeCommit = () -> this.client = client("another").build(); this.store.conflicts = 1;
		rejected(INVALID_CLIENT, 400, token(codeForm(code()) + "&client_secret=" + encode(SECRET), null));
	}
	@Test void closedRequestKeepsNoSecretAndPrintsNone() {
		OAuthServerRequest request = OAuthIssuerEngineFixture.post(OAuthServerRequest.Endpoint.TOKEN, "client_id=client&client_secret=" + encode(SECRET));
		byte[] copy = request.clientSecret(); assertArrayEquals(bytes(SECRET), copy); assertNotSame(copy, request.clientSecret());
		assertNull(request.value("client_secret")); assertFalse(request.toString().contains("cret="));
		request.close(); assertArrayEquals(new byte[bytes(SECRET).length], request.clientSecret());
	}
}
