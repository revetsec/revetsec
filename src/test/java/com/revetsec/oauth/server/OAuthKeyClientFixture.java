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
import com.revetsec.internal.http.Deadline;
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.json.JsonObject;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.testing.TestJwk;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.CHALLENGE;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.VERIFIER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.form;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static org.junit.jupiter.api.Assertions.*;

/** The public issuer with one client, which is registered or describes itself on its website, and which can hold a key. */
final class OAuthKeyClientFixture {
	static final @NonNull String ISSUER = "https://issuer.example.com/tenant", RESOURCE = "https://resource.example.com/mcp";
	/** The client ID that is also the address of the client's document. */
	static final @NonNull String DOCUMENT = "https://client.example.com/metadata", KEYS = "https://client.example.com/keys";
	static final @NonNull String REDIRECT = "https://client.example.com/callback";
	static final @NonNull Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
	static final @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> RESOURCES = Map.of(RESOURCE, Set.of("read", "write"));
	final @NonNull OAuthAtomicStoreFixture store = new OAuthAtomicStoreFixture(NOW);
	/** The observer's events, and each address that the issuer asked for. */
	final @NonNull List<@NonNull String> events = new ArrayList<>(), fetched = new ArrayList<>();
	final @NonNull String clientId, issuer;
	@Nullable OAuthServerClientRegistration registration;
	/** What the website answers. A null answer means that it cannot be reached. */
	@Nullable String document, keySet = ClientAssertionFixture.keySet();
	int status = 200;
	boolean keysTimeOut;
	final @NonNull OAuthAuthorizationServer server;
	private int assertions;

	OAuthKeyClientFixture(@NonNull String clientId) { this(clientId, Set.of(JwsAlgorithm.ES256)); }
	OAuthKeyClientFixture(@NonNull String clientId, @NonNull Set<@NonNull JwsAlgorithm> algorithms) { this(clientId, algorithms, ISSUER); }
	OAuthKeyClientFixture(@NonNull String clientId, @NonNull Set<@NonNull JwsAlgorithm> algorithms, @NonNull String issuer) {
		this.issuer = issuer; this.clientId = clientId; this.server = server(algorithms);
		assertEquals(OAuthStoreCommitStatus.COMMITTED, this.server.initializeFreshIssuer().getStatus()); this.server.establishNewSubject("subject");
	}
	static @NonNull OAuthKeyClientFixture registered(@Nullable OAuthServerClientAuthentication authentication) {
		OAuthKeyClientFixture fixture = new OAuthKeyClientFixture("client"); fixture.registration = registration("client", authentication); return fixture;
	}
	static @NonNull OAuthKeyClientFixture registeredWithKey() { return registered(OAuthServerClientAuthentication.fromJwksSource(ClientAssertionFixture.keys())); }
	static @NonNull OAuthServerClientRegistration registration(@NonNull String id, @Nullable OAuthServerClientAuthentication authentication) {
		return OAuthServerClientRegistration.withClientId(id).configurationVersion("v1").redirectUris(List.of(URI.create(REDIRECT)))
				.allowedScopesByResource(RESOURCES).refreshTokenPermitted(true).authentication(authentication).build();
	}
	/** Another server process on the same store and the same website. */
	@NonNull OAuthAuthorizationServer server(@NonNull Set<@NonNull JwsAlgorithm> algorithms) { return builder(algorithms).build(); }
	OAuthAuthorizationServer.@NonNull Builder builder(@NonNull Set<@NonNull JwsAlgorithm> algorithms) {
		var key = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
		return OAuthAuthorizationServer.withIssuer(this.issuer).authorizationEndpoint(URI.create(this.issuer + "/authorize")).tokenEndpoint(URI.create(this.issuer + "/token"))
				.jwksEndpoint(URI.create(this.issuer + "/jwks")).revocationEndpoint(URI.create(this.issuer + "/revoke")).introspectionEndpoint(URI.create(this.issuer + "/introspect"))
				.clientRepository((id, budget) -> Optional.ofNullable(this.registration).filter(client -> client.getClientId().equals(id)))
				.store(this.store).stateSealer(OAuthIssuerEngineFixture.sealer()).resources(RESOURCES).refreshTokensEnabled(true).acknowledgeUnpatchedRuntime(true)
				.signingKeys(OAuthIssuerKeyProvider.fromSnapshot(OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("key",
						key.getPrivateKey(), key.getPublicKey())).generation("g1").publishedAt(NOW.minusSeconds(3600)).build()))
				.grantPolicy((context, budget) -> decision()).clientAssertionAlgorithms(algorithms)
				.clientMetadataPolicy(OAuthClientMetadataPolicy.withAddressResolver((host, budget) -> { throw new AssertionError("The transport is replaced."); })
						.cache(InMemoryOAuthClientMetadataCache.fromMaximumEntries(8)).build())
				.clientMetadataTransport((uri, deadline) -> answer(uri))
				.clock(new Clock() {
					@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
					@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
					@Override public @NonNull Instant instant() { return OAuthKeyClientFixture.this.store.authorityNow; }
				})
				.observer(new OAuthServerObserver() {
					@Override public void didRejectAssertion(@NonNull AssertionKind kind, @NonNull AssertionRejectionReason reason) {
						OAuthKeyClientFixture.this.events.add(kind + " " + reason);
					}
					@Override public void didRejectEndpoint(@NonNull Endpoint endpoint, OAuthServerException.@NonNull Reason reason, @Nullable Integer statusCode, @NonNull Duration elapsed) {
						OAuthKeyClientFixture.this.events.add(endpoint + " " + reason);
					}
				});
	}
	private @NonNull RawResponse answer(@NonNull URI uri) throws HttpExchangeException {
		this.fetched.add(uri.toString());
		String body = uri.toString().equals(DOCUMENT) ? this.document : this.keySet;
		if (uri.toString().equals(KEYS) && this.keysTimeOut) throw new HttpExchangeException(HttpExchangeException.Kind.TIMEOUT);
		if (body == null) throw new IllegalStateException("unreachable");
		return new RawResponse(this.status, HttpHeaders.of(Map.of(), (name, value) -> true), body.getBytes(StandardCharsets.UTF_8), null, false, Duration.ZERO);
	}
	static @NonNull OAuthAuthorizationDecision decision() {
		return OAuthAuthorizationDecision.withSubject("subject").authorizedScopesByResource(RESOURCES).refreshTokenPermitted(true).build();
	}
	/** A document that this client could publish; {@code members} are raw JSON and say how it authenticates. */
	@NonNull OAuthKeyClientFixture publishes(@NonNull String members) {
		this.document = "{\"client_id\":\"" + DOCUMENT + "\",\"client_name\":\"Client\",\"redirect_uris\":[\"" + REDIRECT + "\"],"
				+ "\"grant_types\":[\"authorization_code\",\"refresh_token\"]," + members + "}";
		return this;
	}
	/** A client that signs with the key at its {@code jwks_uri}. */
	static @NonNull OAuthKeyClientFixture documentWithKey() {
		return new OAuthKeyClientFixture(DOCUMENT).publishes("\"token_endpoint_auth_method\":\"private_key_jwt\",\"token_endpoint_auth_signing_alg\":\"ES256\",\"jwks_uri\":\"" + KEYS + "\"");
	}
	/** A good assertion, which a test can spoil. */
	@NonNull ClientAssertionFixture assertion() {
		return ClientAssertionFixture.from(this.clientId, this.issuer, this.store.authorityNow).jti("assertion-" + this.assertions++);
	}
	@NonNull OAuthAuthorizationResult begin(@NonNull BrowserBinding browser) {
		return this.server.beginAuthorizationResult("GET", form(Map.of("client_id", this.clientId, "response_type", "code", "redirect_uri", REDIRECT, "resource", RESOURCE,
				"code_challenge_method", "S256", "code_challenge", CHALLENGE, "state", "state")), new byte[0], Map.of(), browser);
	}
	/** Signs the user in and returns the code. The events and fetches of the sign-in are forgotten. */
	@NonNull String code() {
		BrowserBinding browser = BrowserBinding.fresh();
		var interaction = assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class, begin(browser)).getInteraction();
		String location = assertInstanceOf(OAuthAuthorizationResult.Completed.class, this.server.completeAuthorizationResult(interaction.getInteractionValue(), browser, decision()))
				.getResponse().getLocationWithCredentials().orElseThrow().toString();
		this.events.clear(); this.fetched.clear();
		return location.substring(location.indexOf("code=") + 5).split("&", 2)[0];
	}
	static @NonNull Map<@NonNull String, @NonNull String> codeFields(@NonNull String code) {
		return Map.of("grant_type", "authorization_code", "code", code, "redirect_uri", REDIRECT, "resource", RESOURCE, "code_verifier", VERIFIER);
	}
	static @NonNull Map<@NonNull String, @NonNull String> refreshFields(@NonNull String token) {
		return Map.of("grant_type", "refresh_token", "refresh_token", token, "resource", RESOURCE);
	}
	private static byte @NonNull [] body(@NonNull Map<@NonNull String, @NonNull String> fields, @Nullable String assertion) {
		Map<String, String> all = new LinkedHashMap<>(fields);
		if (assertion != null) { all.put("client_assertion_type", ClientAssertionFixture.TYPE); all.put("client_assertion", assertion); }
		return form(all).getBytes(StandardCharsets.UTF_8);
	}
	private static final @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> HEADERS = Map.of("Content-Type", List.of("application/x-www-form-urlencoded"));
	@NonNull OAuthTokenResult token(@NonNull Map<@NonNull String, @NonNull String> fields, @Nullable String assertion) {
		return this.server.tokenResult("POST", null, body(fields, assertion), HEADERS);
	}
	@NonNull OAuthTokenResult token(@NonNull OAuthAuthorizationServer on, @NonNull Map<@NonNull String, @NonNull String> fields, @Nullable String assertion) {
		return on.tokenResult("POST", null, body(fields, assertion), HEADERS);
	}
	@NonNull OAuthRevocationResult revoke(@NonNull Map<@NonNull String, @NonNull String> fields, @Nullable String assertion) {
		return revoke(this.server, fields, assertion);
	}
	@NonNull OAuthRevocationResult revoke(@NonNull OAuthAuthorizationServer on, @NonNull Map<@NonNull String, @NonNull String> fields, @Nullable String assertion) {
		return on.revokeResult("POST", null, body(fields, assertion), HEADERS);
	}
	@NonNull JsonObject issued() { return issued(token(codeFields(code()), assertion().signed())); }
	static @NonNull JsonObject issued(@NonNull OAuthTokenResult result) {
		return OAuthStoreRecordCodecV2.parse(new String(assertInstanceOf(OAuthTokenResult.Succeeded.class, result).getResponse().toHttpBodyWithCredentials(), StandardCharsets.UTF_8), 65536);
	}
	static void refused(OAuthServerException.@NonNull Reason reason, @NonNull OAuthTokenResult result) {
		OAuthTokenResult.Rejected rejected = assertInstanceOf(OAuthTokenResult.Rejected.class, result); assertEquals(reason, rejected.getReason());
		refused(rejected.getResponse());
	}
	static void refused(OAuthServerException.@NonNull Reason reason, @NonNull OAuthRevocationResult result) {
		OAuthRevocationResult.Rejected rejected = assertInstanceOf(OAuthRevocationResult.Rejected.class, result); assertEquals(reason, rejected.getReason());
		refused(rejected.getResponse());
	}
	/** The client never learns what was wrong with its assertion. */
	private static void refused(@NonNull OAuthServerResponse response) {
		assertEquals(400, response.getStatusCode());
		assertEquals("{\"error\":\"invalid_client\"}", new String(response.toHttpBodyWithCredentials(), StandardCharsets.UTF_8));
	}
	boolean active(@NonNull JsonObject tokens) { return active(text(tokens, "access_token")); }
	boolean active(@NonNull String accessToken) {
		var token = assertInstanceOf(BearerTokenResult.Present.class, BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + accessToken))).getToken();
		return this.server.validateAccessTokenResult(token, RESOURCE) instanceof OAuthIssuerAccessTokenResult.Succeeded;
	}
	@NonNull Map<@NonNull OAuthStoreKey, @NonNull OAuthStoreEntry> snapshot() { return Map.copyOf(this.store.rows); }
	static @NonNull Deadline deadline() { return Deadline.fromNow(Duration.ofSeconds(10)); }
}
