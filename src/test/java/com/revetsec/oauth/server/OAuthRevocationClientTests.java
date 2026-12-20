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

import com.revetsec.SealingKey;
import com.revetsec.StateSealer;
import com.revetsec.internal.encoding.EncodingException;
import com.revetsec.internal.encoding.FormUrlEncoding;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.internal.json.JsonCodec;
import com.revetsec.internal.json.JsonLimits;
import com.revetsec.internal.json.JsonParseException;
import com.revetsec.json.JsonArray;
import com.revetsec.json.JsonObject;
import com.revetsec.json.JsonString;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.testing.TestJwk;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** Who can end a grant at the revocation endpoint. The client's website has no say, and the client's ID, resource and epochs decide. */
final class OAuthRevocationClientTests {
	private static final @NonNull String ISSUER = "https://issuer.example.com";
	private static final @NonNull String ID = "https://client.example.com/metadata";
	private static final @NonNull String REDIRECT = "https://client.example.com/callback";
	private static final @NonNull String RESOURCE = "https://resource.example.com/mcp";
	private static final @NonNull String BROWSER = "A".repeat(43);
	private static final @NonNull String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
	private static final @NonNull String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
	private static final @NonNull Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	private static final @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> RESOURCES = Map.of(RESOURCE, Set.of("read", "write"));

	/** One store behind servers with different metadata policies, one client website and at most one registration. */
	private static final class Fixture {
		private final @NonNull OAuthAtomicStoreFixture store = new OAuthAtomicStoreFixture(NOW);
		private final @NonNull OAuthAuthorizationServer server;
		private @Nullable OAuthServerClientRegistration registration;
		private @Nullable RuntimeException repositoryFailure;
		private @NonNull String website = "healthy";
		private int fetches;

		private Fixture() {
			this.server = server(policy().build());
			assertEquals(OAuthStoreCommitStatus.COMMITTED, this.server.initializeFreshIssuer().getStatus());
			this.server.establishNewSubject("subject");
		}
		private static OAuthClientMetadataPolicy.@NonNull Builder policy() {
			return OAuthClientMetadataPolicy.withAddressResolver((host, budget) -> { throw new AssertionError("The transport is replaced."); })
					.cache(InMemoryOAuthClientMetadataCache.fromMaximumEntries(8));
		}
		private @NonNull OAuthAuthorizationServer server(@NonNull OAuthClientMetadataPolicy metadata) {
			byte[] material = new byte[32];
			for (int i = 0; i < 32; i++) material[i] = (byte) (i + 1);
			Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
			var key = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
			return OAuthAuthorizationServer.withIssuer(ISSUER).authorizationEndpoint(URI.create(ISSUER + "/authorize"))
					.tokenEndpoint(URI.create(ISSUER + "/token")).jwksEndpoint(URI.create(ISSUER + "/jwks")).revocationEndpoint(URI.create(ISSUER + "/revoke"))
					.stateSealer(StateSealer.withActiveKey(SealingKey.fromBase64("key", Base64.getEncoder().encodeToString(material))).clock(clock).build())
					.signingKeys(OAuthIssuerKeyProvider.fromSnapshot(OAuthIssuerKeySnapshot.withActiveKey(
							OAuthIssuerSigningKey.fromRsaKeyPair("key", key.getPrivateKey(), key.getPublicKey())).generation("g1").publishedAt(NOW.minusSeconds(3600)).build()))
					.store(this.store).resources(RESOURCES).clock(clock).acknowledgeUnpatchedRuntime(true).refreshTokensEnabled(true)
					.clientRepository((id, budget) -> {
						if (this.repositoryFailure != null) throw this.repositoryFailure;
						return Optional.ofNullable(this.registration).filter(client -> client.getClientId().equals(id));
					})
					.grantPolicy((context, budget) -> decision())
					.clientMetadataPolicy(metadata).clientMetadataTransport((uri, deadline) -> {
						this.fetches++;
						return answer(this.website);
					}).build();
		}
		private @NonNull JsonObject issued() {
			String query = form(Map.of("client_id", ID, "response_type", "code", "redirect_uri", REDIRECT, "resource", RESOURCE,
					"code_challenge_method", "S256", "code_challenge", CHALLENGE));
			var interaction = assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,
					this.server.beginAuthorizationResult("GET", query, new byte[0], Map.of(), BROWSER)).getInteraction();
			String location = assertInstanceOf(OAuthAuthorizationResult.Completed.class, this.server.completeAuthorizationResult(
					interaction.getInteractionValue(), BROWSER, decision())).getResponse().getLocationWithCredentials().orElseThrow().toString();
			String code = location.substring(location.indexOf("code=") + 5).split("&", 2)[0];
			var fields = new LinkedHashMap<String, String>(Map.of("grant_type", "authorization_code", "code", code, "redirect_uri", REDIRECT,
					"resource", RESOURCE, "code_verifier", VERIFIER));
			boolean confidential = this.registration != null && this.registration.getAuthentication().isConfidential();
			if (!confidential) fields.put("client_id", ID);
			return json(assertInstanceOf(OAuthTokenResult.Succeeded.class, this.server.tokenResult("POST", null, bytes(form(fields)),
					headers(confidential ? "secret" : null))).getResponse());
		}
		private @NonNull OAuthTokenResult refresh(@NonNull OAuthAuthorizationServer on, @NonNull String token) {
			return on.tokenResult("POST", null, bytes(form(Map.of("grant_type", "refresh_token", "client_id", ID, "refresh_token", token, "resource", RESOURCE))), headers(null));
		}
		private @NonNull OAuthRevocationResult revoke(@NonNull OAuthAuthorizationServer on, @NonNull String clientId, @NonNull String token) {
			return on.revokeResult("POST", null, bytes(form(Map.of("client_id", clientId, "token", token))), headers(null));
		}
		private @NonNull OAuthRevocationResult revokeWithSecret(@NonNull String secret, @NonNull String token) {
			return this.server.revokeResult("POST", null, bytes(form(Map.of("token", token))), headers(secret));
		}
		private boolean active(@NonNull JsonObject tokens) {
			var token = assertInstanceOf(BearerTokenResult.Present.class, BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + text(tokens, "access_token")))).getToken();
			return this.server.validateAccessTokenResult(token, RESOURCE) instanceof OAuthIssuerAccessTokenResult.Succeeded;
		}
		/** Runs the request, which must neither ask the website nor change a stored record. */
		private @NonNull OAuthRevocationResult withoutEffect(@NonNull Supplier<@NonNull OAuthRevocationResult> request) {
			int before = this.fetches;
			var rows = Map.copyOf(this.store.rows);
			var result = request.get();
			assertEquals(before, this.fetches);
			assertEquals(rows, this.store.rows);
			return result;
		}
	}
	private static @NonNull OAuthAuthorizationDecision decision() {
		return OAuthAuthorizationDecision.withSubject("subject").authorizedScopesByResource(RESOURCES).refreshTokenPermitted(true).build();
	}
	private static @NonNull OAuthServerClientRegistration registration(@Nullable String secret) {
		return OAuthServerClientRegistration.withClientId(ID).configurationVersion("v1").redirectUris(List.of(URI.create(REDIRECT)))
				.allowedScopesByResource(RESOURCES).refreshTokenPermitted(true)
				.authentication(secret == null ? null : OAuthServerClientAuthentication.fromClientSecretVerifier(
						(id, value, budget) -> Arrays.equals(value, secret.getBytes(StandardCharsets.UTF_8)))).build();
	}
	private static @NonNull RawResponse answer(@NonNull String website) {
		if (website.equals("unreachable")) throw new IllegalStateException("unreachable");
		int status = website.matches("[0-9]+") ? Integer.parseInt(website) : 200;
		boolean changed = website.equals("changed");
		var document = JsonObject.builder().put("client_id", ID).put("client_name", changed ? "Renamed" : "Client").put("token_endpoint_auth_method", "none")
				.put("redirect_uris", JsonArray.fromElements(List.of(JsonString.fromValue(changed ? REDIRECT + "/new" : REDIRECT))))
				.put("grant_types", JsonArray.fromElements(changed ? List.of(JsonString.fromValue("authorization_code"))
						: List.of(JsonString.fromValue("authorization_code"), JsonString.fromValue("refresh_token")))).build();
		return new RawResponse(status, HttpHeaders.of(Map.of(), (name, value) -> true),
				bytes(website.equals("invalid") ? "<html>" : document.toJson()), null, false, Duration.ZERO);
	}
	private static @NonNull String form(@NonNull Map<@NonNull String, @NonNull String> fields) {
		return String.join("&", fields.entrySet().stream().map(field -> encode(field.getKey()) + "=" + encode(field.getValue())).toList());
	}
	private static @NonNull String encode(@NonNull String value) {
		try { return FormUrlEncoding.encode(value); } catch (EncodingException failure) { throw new AssertionError(failure); }
	}
	private static byte @NonNull [] bytes(@NonNull String value) { return value.getBytes(StandardCharsets.UTF_8); }
	private static @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers(@Nullable String secret) {
		var headers = new LinkedHashMap<String, List<String>>(Map.of("Content-Type", List.of("application/x-www-form-urlencoded")));
		if (secret != null) headers.put("Authorization", List.of("Basic " + Base64.getEncoder().encodeToString(bytes(encode(ID) + ":" + secret))));
		return headers;
	}
	private static @NonNull JsonObject json(@NonNull OAuthServerResponse response) {
		try { return (JsonObject) JsonCodec.parse(response.toHttpBodyWithCredentials(), JsonLimits.protocolDocument(32768)); }
		catch (JsonParseException failure) { throw new AssertionError(failure); }
	}
	private static @NonNull String text(@NonNull JsonObject object, @NonNull String name) { return ((JsonString) object.find(name).orElseThrow()).getValue(); }
	private static void empty200(@NonNull OAuthRevocationResult result) {
		var response = assertInstanceOf(OAuthRevocationResult.Succeeded.class, result).getResponse();
		assertEquals(200, response.getStatusCode());
		assertEquals(0, response.toHttpBodyWithCredentials().length);
		assertEquals(OAuthStatusResponse.revocation(32768, 16384).response().getHeaders(), response.getHeaders());
	}
	private static void refused(OAuthServerException.@NonNull Reason reason, int status, @NonNull OAuthRevocationResult result) {
		var rejected = assertInstanceOf(OAuthRevocationResult.Rejected.class, result);
		assertEquals(reason, rejected.getReason());
		assertEquals(status, rejected.getResponse().getStatusCode());
		assertEquals("{\"error\":\"invalid_client\"}", new String(rejected.getResponse().toHttpBodyWithCredentials(), StandardCharsets.US_ASCII));
	}

	@TestFactory @NonNull Stream<@NonNull DynamicTest> theClientsWebsiteIsNeverAsked() {
		return Stream.of("healthy", "changed", "invalid", "unreachable", "401", "403", "404", "410", "429", "503").flatMap(website ->
				Stream.of("access_token", "refresh_token").map(kind -> DynamicTest.dynamicTest(website + " " + kind, () -> {
					var f = new Fixture();
					var tokens = f.issued();
					assertTrue(f.active(tokens));
					int before = f.fetches;
					f.website = website;
					empty200(f.revoke(f.server, ID, text(tokens, kind)));
					assertEquals(before, f.fetches);
					assertFalse(f.active(tokens));
					f.website = "healthy";
					assertEquals(OAuthServerException.Reason.INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, f.refresh(f.server, text(tokens, "refresh_token"))).getReason());
					// A repeated request ends nothing more and gets the same answer.
					empty200(f.withoutEffect(() -> f.revoke(f.server, ID, text(tokens, kind))));
				})));
	}
	@Test void aClientThatLostItsPlaceOnTheOriginListCanStillRevoke() {
		var f = new Fixture();
		var tokens = f.issued();
		var narrowed = f.server(Fixture.policy().allowedOrigins(Set.of(URI.create("https://other.example.com"))).build());
		int before = f.fetches;
		assertEquals(OAuthServerException.Reason.UNKNOWN_CLIENT, assertInstanceOf(OAuthTokenResult.Rejected.class, f.refresh(narrowed, text(tokens, "refresh_token"))).getReason());
		assertTrue(f.active(tokens));
		empty200(f.revoke(narrowed, ID, text(tokens, "refresh_token")));
		assertFalse(f.active(tokens));
		assertEquals(before, f.fetches);
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> aRegistrationAndADocumentCanReplaceEachOther() {
		return Stream.of("document to public", "public to document", "confidential to document", "confidential to public").map(change -> DynamicTest.dynamicTest(change, () -> {
			var f = new Fixture();
			f.registration = change.startsWith("public") ? registration(null) : change.startsWith("confidential") ? registration("secret") : null;
			var tokens = f.issued();
			int before = f.fetches;
			f.registration = change.endsWith("public") ? registration(null) : null;
			empty200(f.revoke(f.server, ID, text(tokens, "access_token")));
			assertFalse(f.active(tokens));
			assertEquals(before, f.fetches);
		}));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> aConfidentialRegistrationMustAuthenticateEvenForOlderGrants() {
		return Stream.of("document", "public", "confidential").map(origin -> DynamicTest.dynamicTest(origin, () -> {
			var f = new Fixture();
			f.registration = origin.equals("document") ? null : registration(origin.equals("public") ? null : "secret");
			var tokens = f.issued();
			f.registration = registration("secret");
			for (String token : List.of(text(tokens, "refresh_token"), text(tokens, "access_token"), "unknown")) {
				refused(OAuthServerException.Reason.INVALID_CLIENT, 400, f.withoutEffect(() -> f.revoke(f.server, ID, token)));
				refused(OAuthServerException.Reason.INVALID_CLIENT, 401, f.withoutEffect(() -> f.revokeWithSecret("wrong", token)));
			}
			assertTrue(f.active(tokens));
			empty200(f.revokeWithSecret("secret", text(tokens, "access_token")));
			assertFalse(f.active(tokens));
		}));
	}
	@Test void credentialsNeedARegistrationAndNeverFallBackToAMetadataUrl() {
		var f = new Fixture();
		var tokens = f.issued();
		refused(OAuthServerException.Reason.UNKNOWN_CLIENT, 401, f.withoutEffect(() -> f.revokeWithSecret("secret", text(tokens, "refresh_token"))));
		assertTrue(f.active(tokens));
	}
	@Test void aRepositoryFailureIsNotAnUnregisteredClient() {
		var f = new Fixture();
		var tokens = f.issued();
		f.repositoryFailure = new IllegalStateException("unavailable");
		var failure = assertThrows(OAuthServerTransportException.class, () -> f.withoutEffect(() -> f.revoke(f.server, ID, text(tokens, "refresh_token"))));
		assertEquals(OAuthServerException.Reason.SERVICE_UNAVAILABLE, failure.getReason());
		f.repositoryFailure = null;
		assertTrue(f.active(tokens));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> anotherClientOrResourceGetsTheSameAnswerAndEndsNothing() {
		return Stream.of("https://other.example.com/metadata", ID + "/", ID + "?x", "https://CLIENT.example.com/metadata", "https://client.example.com:443/metadata")
				.flatMap(id -> Stream.of("access_token", "refresh_token").map(kind -> DynamicTest.dynamicTest(id + " " + kind, () -> {
					var f = new Fixture();
					var tokens = f.issued();
					empty200(f.withoutEffect(() -> f.revoke(f.server, id, text(tokens, kind))));
					empty200(f.withoutEffect(() -> f.server.revokeResult("POST", null,
							bytes(form(Map.of("client_id", ID, "token", text(tokens, kind), "resource", "https://other.example.com/mcp"))), headers(null))));
					assertTrue(f.active(tokens));
				})));
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> anIdThatCannotNameADocumentStaysUnknown() {
		return Stream.of("desktop", "http://client.example.com/metadata", "https://client.example.com", "https://client.example.com/a/../metadata",
				"https://client.example.com/a/%2e%2e/metadata", "https://user@client.example.com/metadata", ID + "#fragment", "https://*.example.com/metadata",
				"https://127.0.0.1/metadata", "https://client.example.com:0/metadata", "https://client.example.com/" + "a".repeat(2048)).map(id -> DynamicTest.dynamicTest(id.length() > 100 ? "too long" : id, () -> {
					var f = new Fixture();
					var tokens = f.issued();
					var result = assertInstanceOf(OAuthRevocationResult.Rejected.class, f.withoutEffect(() -> f.revoke(f.server, id, text(tokens, "refresh_token"))));
					assertEquals(400, result.getResponse().getStatusCode());
					assertEquals(id.length() > 2048 ? OAuthServerException.Reason.MALFORMED_REQUEST : OAuthServerException.Reason.UNKNOWN_CLIENT, result.getReason());
					assertTrue(f.active(tokens));
				}));
	}
	@Test void anIssuerWithoutMetadataDocumentsKnowsOnlyItsRegistrations() {
		var f = new Fixture();
		var tokens = f.issued();
		var disabled = f.server(OAuthClientMetadataPolicy.disabledInstance());
		refused(OAuthServerException.Reason.UNKNOWN_CLIENT, 400, f.withoutEffect(() -> f.revoke(disabled, ID, text(tokens, "refresh_token"))));
		assertTrue(f.active(tokens));
		f.registration = registration(null);
		empty200(f.revoke(disabled, ID, text(tokens, "refresh_token")));
		assertFalse(f.active(tokens));
	}
}
