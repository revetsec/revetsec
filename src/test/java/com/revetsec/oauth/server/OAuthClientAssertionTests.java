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
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.JwsSigner;
import com.revetsec.json.JsonObject;
import com.revetsec.oauth.AuthorizationCompletionResult;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oauth.AuthorizationResponseParseResult;
import com.revetsec.oauth.AuthorizationServerMetadata;
import com.revetsec.oauth.AuthorizationServerMetadataParseResult;
import com.revetsec.oauth.AuthorizationStartResult;
import com.revetsec.oauth.ClientAssertionKeyProvider;
import com.revetsec.oauth.ClientAssertionSigningKey;
import com.revetsec.oauth.ClientAuthentication;
import com.revetsec.oauth.InMemoryPendingAuthorizationStore;
import com.revetsec.oauth.OAuthClient;
import com.revetsec.oauth.OAuthTokenRequestResult;
import com.revetsec.oauth.PendingAuthorizationSaveResult;
import com.revetsec.oauth.PendingAuthorizationSource;
import com.revetsec.oauth.TokenRequestOptions;
import com.revetsec.oauth.TokenTypeHint;
import com.revetsec.testing.TestHttpsServer;
import com.revetsec.testing.TestJws;
import com.revetsec.testing.TestTls;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.codeFields;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.issued;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.refreshFields;
import static com.revetsec.oauth.server.OAuthKeyClientFixture.refused;
import static com.revetsec.oauth.server.OAuthServerException.Reason.INVALID_CLIENT;
import static com.revetsec.oauth.server.OAuthServerException.Reason.MALFORMED_REQUEST;
import static com.revetsec.oauth.server.OAuthServerException.Reason.UNKNOWN_CLIENT;
import static org.junit.jupiter.api.Assertions.*;

/** A registered client that authenticates with its private key, through the public engine. */
final class OAuthClientAssertionTests {
	OAuthClientAssertionTests() { }
	@Test void keyWorksForEveryRequestOfASignIn() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registeredWithKey();
		JsonObject first = issued(f.token(codeFields(f.code()), f.assertion().signed()));
		// The client_id parameter is optional next to an assertion.
		var fields = new java.util.LinkedHashMap<>(refreshFields(text(first, "refresh_token"))); fields.put("client_id", "client");
		JsonObject second = issued(f.token(fields, f.assertion().signed())); assertTrue(f.active(second));
		assertInstanceOf(OAuthRevocationResult.Succeeded.class, f.revoke(Map.of("token", text(second, "access_token")), f.assertion().signed()));
		assertEquals(List.of(), f.events); assertEquals(List.of(), f.fetched); assertFalse(f.active(second));
	}
	/** Revetsec's own client with a key needs no setting for this issuer, from the sign-in to the revocation. It takes everything from the issuer's metadata. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> revetsecClientSignsInRefreshesAndRevokes() {
		return Stream.of("client", OAuthKeyClientFixture.DOCUMENT).map(id -> DynamicTest.dynamicTest(id, () -> {
			try (TestHttpsServer front = TestHttpsServer.start()) {
				OAuthKeyClientFixture f = new OAuthKeyClientFixture(id, Set.of(JwsAlgorithm.ES256, JwsAlgorithm.RS256), front.getBaseUri().toString());
				if (id.equals("client")) f.registration = OAuthKeyClientFixture.registration(id, OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys()));
				else f.publishes("\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks_uri\":\"" + OAuthKeyClientFixture.KEYS + "\"");
				front.script("/token", exchange -> send(exchange, assertInstanceOf(OAuthTokenResult.Succeeded.class,
						f.server.tokenResult("POST", null, exchange.getRequest().getBody(), contentType(exchange))).getResponse()));
				front.script("/revoke", exchange -> send(exchange, assertInstanceOf(OAuthRevocationResult.Succeeded.class,
						f.server.revokeResult("POST", null, exchange.getRequest().getBody(), contentType(exchange))).getResponse()));
				AuthorizationServerMetadata metadata = assertInstanceOf(AuthorizationServerMetadataParseResult.Succeeded.class, AuthorizationServerMetadata.fromJsonResult(f.issuer,
						new String(f.server.metadataResponse("GET").toHttpBodyWithCredentials(), StandardCharsets.UTF_8))).getMetadata();
				var key = ClientAssertionFixture.KEY; Clock clock = Clock.fixed(OAuthKeyClientFixture.NOW, ZoneOffset.UTC);
				OAuthClient client = OAuthClient.withAuthorizationServerMetadata(metadata).clientId(id).redirectUri(URI.create(OAuthKeyClientFixture.REDIRECT)).scopes(Set.of("read", "write"))
						.resources(List.of(URI.create(OAuthKeyClientFixture.RESOURCE))).httpClient(TestTls.httpClient()).clock(clock).clientAuthentication(ClientAuthentication.fromPrivateKeyJwt(ClientAssertionKeyProvider.fromKey(
								ClientAssertionSigningKey.withSigner(JwsSigner.fromEcKeyPair(key.getPrivateKey(), key.getPublicKey(), JwsAlgorithm.ES256)).keyId("client-key").build()))).build();
				var redirect = assertInstanceOf(AuthorizationStartResult.Prepared.class, client.beginAuthorizationResult()).getRedirect();
				BrowserBinding browser = BrowserBinding.fresh(); var pending = InMemoryPendingAuthorizationStore.builder().clock(clock).build();
				assertEquals(PendingAuthorizationSaveResult.SAVED, redirect.getPendingAuthorization().saveToResult(pending, browser));
				var interaction = assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class, f.server.beginAuthorizationResult("GET", redirect.getAuthorizationUri().getRawQuery(), new byte[0], Map.of(), browser)).getInteraction();
				URI answer = assertInstanceOf(OAuthAuthorizationResult.Completed.class, f.server.completeAuthorizationResult(interaction.getInteractionValue(), browser, OAuthKeyClientFixture.decision())).getResponse().getLocationWithCredentials().orElseThrow();
				var response = assertInstanceOf(AuthorizationResponseParseResult.Succeeded.class, AuthorizationResponse.fromQueryStringResult(answer.getRawQuery())).getResponse();
				var first = assertInstanceOf(AuthorizationCompletionResult.Succeeded.class, client.completeAuthorizationResult(response, PendingAuthorizationSource.fromStore(pending, browser), URI.create(OAuthKeyClientFixture.REDIRECT))).getTokens();
				var second = assertInstanceOf(OAuthTokenRequestResult.Succeeded.class, client.refreshResult(first.getRefreshToken().orElseThrow(),
						TokenRequestOptions.builder().resources(List.of(URI.create(OAuthKeyClientFixture.RESOURCE))).build())).getTokens();
				String access = second.getAccessToken().getValue(); assertTrue(f.active(access));
				assertInstanceOf(com.revetsec.oauth.OAuthRevocationResult.Succeeded.class, client.revokeResult(access, TokenTypeHint.ACCESS_TOKEN));
				assertEquals(List.of(), f.events); assertFalse(f.active(access));
			}
		}));
	}
	private static @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> contentType(TestHttpsServer.@NonNull Exchange exchange) {
		return Map.of("Content-Type", List.of(exchange.getRequest().getHeader("Content-Type").orElseThrow()));
	}
	private static void send(TestHttpsServer.@NonNull Exchange exchange, @NonNull OAuthServerResponse response) throws java.io.IOException {
		TestHttpsServer.Response.Builder builder = TestHttpsServer.Response.withStatus(response.getStatusCode()).body(response.toHttpBodyWithCredentials());
		response.getHeaders().forEach((name, values) -> { if (!name.equalsIgnoreCase("Content-Length")) values.forEach(value -> builder.header(name, value)); });
		exchange.send(builder.build());
	}
	/** The client gets one fixed answer. The operator learns the cause, once and before the rejection itself. */
	@TestFactory @NonNull Stream<@NonNull DynamicTest> operatorLearnsWhyAnAssertionWasRefused() {
		return Stream.<Map.Entry<String, java.util.function.UnaryOperator<ClientAssertionFixture>>>of(
				Map.entry("MALFORMED", assertion -> assertion.type("at+jwt")), Map.entry("CLIENT_MISMATCH", assertion -> assertion.claim("iss", "https://platform.example")),
				Map.entry("AUDIENCE", assertion -> assertion.claim("aud", "https://other.example")), Map.entry("TIME", assertion -> assertion.expires(OAuthKeyClientFixture.NOW.minusSeconds(60))),
				Map.entry("KEY_OR_SIGNATURE", assertion -> assertion.key(ClientAssertionFixture.OTHER_KEY, TestJws.Algorithm.ES256)))
				.map(wrong -> DynamicTest.dynamicTest(wrong.getKey(), () -> {
					OAuthKeyClientFixture f = OAuthKeyClientFixture.registeredWithKey(); String code = f.code(); var before = f.snapshot();
					refused(INVALID_CLIENT, f.token(codeFields(code), wrong.getValue().apply(f.assertion()).signed()));
					assertEquals(List.of("CLIENT_AUTHENTICATION " + wrong.getKey(), "TOKEN INVALID_CLIENT"), f.events); assertEquals(before, f.snapshot());
					// A client that cannot prove itself spoils nothing.
					issued(f.token(codeFields(code), f.assertion().signed()));
				}));
	}
	/** The registration says how the client authenticates. No other way is accepted in its place, in either direction. */
	@Test void clientMustUseTheMethodOfItsRegistration() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registeredWithKey(); String code = f.code();
		var named = new java.util.LinkedHashMap<>(codeFields(code)); named.put("client_id", "client"); refused(INVALID_CLIENT, f.token(named, null));
		named.put("client_secret", "guess"); refused(INVALID_CLIENT, f.token(named, null));
		assertEquals(List.of("TOKEN INVALID_CLIENT", "TOKEN INVALID_CLIENT"), f.events);
		for (OAuthServerClientAuthentication other : List.of(OAuthServerClientAuthentication.publicClientInstance(), OAuthIssuerEngineFixture.secret("x"))) {
			OAuthKeyClientFixture g = OAuthKeyClientFixture.registered(other); String unused = g.code();
			refused(INVALID_CLIENT, g.token(codeFields(unused), g.assertion().signed()));
			assertEquals(List.of("CLIENT_AUTHENTICATION CLIENT_MISMATCH", "TOKEN INVALID_CLIENT"), g.events);
		}
	}
	@Test void unknownClientIsUnknownWithAnAssertionToo() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registeredWithKey(); String code = f.code();
		refused(UNKNOWN_CLIENT, f.token(codeFields(code), ClientAssertionFixture.from("nobody", OAuthKeyClientFixture.ISSUER, OAuthKeyClientFixture.NOW).signed()));
		assertEquals(List.of(), f.fetched);
	}
	/** A captured request must not become a way to end the victim's grant, which a second use of a code or token otherwise does. */
	@Test void requestSentTwiceLeavesTheGrantAlone() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registeredWithKey(); String code = f.code(), first = f.assertion().signed(), second = f.assertion().signed();
		JsonObject tokens = issued(f.token(codeFields(code), first)); String refresh = text(tokens, "refresh_token"); var before = f.snapshot();
		refused(INVALID_CLIENT, f.token(codeFields(code), first));
		assertEquals(List.of("CLIENT_AUTHENTICATION REPLAYED", "TOKEN INVALID_CLIENT"), f.events); assertEquals(before, f.snapshot());
		JsonObject rotated = issued(f.token(refreshFields(refresh), second)); before = f.snapshot();
		refused(INVALID_CLIENT, f.token(refreshFields(refresh), second)); assertEquals(before, f.snapshot()); assertTrue(f.active(rotated));
		// Without a good assertion a used code or token ends nothing either.
		refused(INVALID_CLIENT, f.token(codeFields(code), f.assertion().key(ClientAssertionFixture.OTHER_KEY, TestJws.Algorithm.ES256).signed()));
		refused(INVALID_CLIENT, f.revoke(Map.of("token", refresh), second)); assertTrue(f.active(rotated));
		// The client itself still ends its grant that way, once the grace period is over.
		f.store.authorityNow = f.store.authorityNow.plusSeconds(31);
		assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(refreshFields(refresh), f.assertion().signed())); assertFalse(f.active(rotated));
	}
	/** Two servers share only the store. Whichever commits first uses the assertion up for both. */
	@Test void twoServersAcceptOneAssertionOnce() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registeredWithKey(); OAuthAuthorizationServer second = f.server(Set.of(JwsAlgorithm.ES256));
		String code = f.code(), assertion = f.assertion().signed(); List<OAuthTokenResult> results = new ArrayList<>();
		f.store.beforeCommit = () -> results.add(f.token(second, codeFields(code), assertion));
		refused(INVALID_CLIENT, f.token(codeFields(code), assertion)); assertTrue(f.active(issued(results.get(0))));
		assertEquals(1, f.store.rows.keySet().stream().filter(key -> key.getKind() == OAuthStoreKey.Kind.CONSUMED_ASSERTION).count());
	}
	/** Keys are not part of who the client is. A withdrawn key stops working at once, and grants stay. */
	@Test void clientCanReplaceItsKeyAndKeepItsGrants() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registeredWithKey(); String refresh = text(f.issued(), "refresh_token");
		f.registration = OAuthKeyClientFixture.registration("client", OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys(ClientAssertionFixture.keySet(ClientAssertionFixture.OTHER_KEY, "new"))));
		refused(INVALID_CLIENT, f.token(refreshFields(refresh), f.assertion().signed()));
		issued(f.token(refreshFields(refresh), f.assertion().key(ClientAssertionFixture.OTHER_KEY, TestJws.Algorithm.ES256).keyId("new").signed()));
	}
	@Test void keyServerThatDoesNotAnswerIsNoWrongAssertion() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registered(OAuthServerClientAuthentication.fromJwksSource(com.revetsec.jose.RemoteJwksSource.withUri(URI.create("https://keys.example/jwks"))
				.httpClient(new com.revetsec.testing.CannedHttpClient()).acknowledgeUnpatchedRuntime(true).build()));
		String code = f.code(); var before = f.snapshot();
		OAuthServerException failure = assertThrows(OAuthServerException.class, () -> f.token(codeFields(code), f.assertion().signed()));
		assertEquals(OAuthServerException.Reason.SERVICE_UNAVAILABLE, failure.getReason()); assertEquals(before, f.snapshot()); assertEquals(List.of(), f.events);
	}
	@Test void introspectionAcceptsNoAssertion() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registeredWithKey(); JsonObject tokens = f.issued();
		byte[] body = OAuthIssuerEngineFixture.form(Map.of("token", text(tokens, "access_token"), "client_assertion_type", ClientAssertionFixture.TYPE, "client_assertion", f.assertion().signed())).getBytes(StandardCharsets.UTF_8);
		assertEquals(MALFORMED_REQUEST, assertInstanceOf(OAuthIntrospectionResult.Rejected.class, f.server.introspectionResult("POST", null, body, Map.of("Content-Type", List.of("application/x-www-form-urlencoded")))).getReason());
		// A registration that could never introspect is refused when it is built.
		var builder = OAuthServerClientRegistration.withClientId("rs").configurationVersion("v1").authorizationCodePermitted(false).introspectionResources(Set.of(OAuthKeyClientFixture.RESOURCE));
		assertThrows(IllegalArgumentException.class, () -> builder.authentication(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys())).build());
		assertNotNull(builder.authentication(OAuthIssuerEngineFixture.secret("x")).build());
	}
	@Test void issuerWithoutTheSettingAcceptsNoAssertionAndOffersNone() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registeredWithKey(); String code = f.code(); OAuthAuthorizationServer off = f.server(Set.of());
		refused(INVALID_CLIENT, f.token(off, codeFields(code), f.assertion().signed()));
		assertEquals(List.of("CLIENT_AUTHENTICATION KEY_OR_SIGNATURE", "TOKEN INVALID_CLIENT"), f.events);
		assertFalse(new String(off.metadataResponse("GET").toHttpBodyWithCredentials(), StandardCharsets.UTF_8).contains("private_key_jwt"));
		issued(f.token(codeFields(code), f.assertion().signed()));
	}
	/** An interaction that the client began as a public client may be finished with a key, and not the other way round. */
	@Test void clientMayMoveToAKeyButNotAwayFromIt() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registered(null); String code = f.code();
		f.registration = OAuthKeyClientFixture.registration("client", OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys()));
		String refresh = text(issued(f.token(codeFields(code), f.assertion().signed())), "refresh_token");
		f.registration = OAuthKeyClientFixture.registration("client", null);
		var fields = new java.util.LinkedHashMap<>(refreshFields(refresh)); fields.put("client_id", "client");
		assertEquals(OAuthServerException.Reason.INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, f.token(fields, null)).getReason());
	}
	@SuppressWarnings("NullAway") // Deliberately violates the contract to check the boundary.
	@Test void builderChecksItsAlgorithms() {
		var builder = OAuthAuthorizationServer.withIssuer(OAuthKeyClientFixture.ISSUER);
		for (JwsAlgorithm algorithm : List.of(JwsAlgorithm.HS256, JwsAlgorithm.ML_DSA_65)) assertThrows(IllegalArgumentException.class, () -> builder.clientAssertionAlgorithms(Set.of(algorithm)));
		assertSame(builder, builder.clientAssertionAlgorithms(null)); assertSame(builder, builder.clientAssertionAlgorithms(Set.of()));
		assertThrows(NullPointerException.class, () -> builder.clientAssertionAlgorithms(java.util.Collections.singleton(null)));
		assertThrows(NullPointerException.class, () -> OAuthServerClientAuthentication.fromJwksSource(null));
		assertEquals("OAuthServerClientAuthentication{configuration=<redacted>}", OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys()).toString());
	}
	@Test void signInOfARegisteredKeyClientFetchesNothing() {
		OAuthKeyClientFixture f = OAuthKeyClientFixture.registeredWithKey();
		assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class, f.begin(BrowserBinding.fresh())); assertEquals(List.of(), f.fetched);
	}
}
