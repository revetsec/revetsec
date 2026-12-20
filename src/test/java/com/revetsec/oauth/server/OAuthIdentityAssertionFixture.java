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
import com.revetsec.internal.http.HttpExchangeException;
import com.revetsec.internal.http.RawResponse;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.json.JsonObject;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.testing.TestJwk;
import com.revetsec.testing.TestJws;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.form;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static org.junit.jupiter.api.Assertions.*;

/** The public issuer, a customer's identity provider with its website, and clients that are registered or describe themselves. */
final class OAuthIdentityAssertionFixture {
	static final @NonNull String ISSUER = "https://issuer.example.com/tenant", MCP = "https://resource.example.com/mcp", FILES = "https://resource.example.com/files";
	static final @NonNull String PROVIDER = "https://idp.example.com/org", DISCOVERY = PROVIDER + "/.well-known/openid-configuration", PROVIDER_KEYS = "https://keys.example.net/org";
	static final @NonNull String GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer", TYPE = "oauth-id-jag+jwt";
	static final TestJwk.@NonNull Fixture KEY = TestJwk.Fixture.SP_SIGNING_RSA_2048, ATTACKER = TestJwk.Fixture.NEGATIVE_ATTACKER_RSA_2048;
	static final @NonNull Instant NOW = OAuthKeyClientFixture.NOW;
	static final @NonNull Map<@NonNull String, @NonNull Set<@NonNull String>> RESOURCES = Map.of(MCP, Set.of("read", "write"), FILES, Set.of("read"));
	static final @NonNull String NOT_ACCEPTED = "The identity assertion was not accepted.", OTHER_PARTY = "The identity assertion is for another server, client or organization.",
			WRONG_TIME = "The identity assertion has expired, is not valid yet, or is valid for too long.", NO_RESOURCE = "The requested resource is not available.",
			USED = "The identity assertion was already used.", NOT_PERMITTED = "The user or the client may not use this resource.";
	final @NonNull OAuthAtomicStoreFixture store = new OAuthAtomicStoreFixture(NOW);
	/** The observer's events, the addresses that the issuer asked for, and what the application was asked. */
	final @NonNull List<@NonNull String> events = new ArrayList<>(), fetched = new ArrayList<>();
	final @NonNull List<@NonNull OAuthIdentityAssertionIssuerHint> hints = new ArrayList<>();
	final @NonNull List<@NonNull OAuthIdentityAssertionContext> contexts = new ArrayList<>();
	/** The web: an address that has no answer cannot be reached. */
	final @NonNull Map<@NonNull String, @NonNull Answer> web = new HashMap<>();
	final @NonNull Map<@NonNull String, @NonNull OAuthServerClientRegistration> clients = new HashMap<>();
	@NonNull Function<@NonNull OAuthIdentityAssertionIssuerHint, @Nullable Optional<@NonNull OAuthIdentityAssertionIssuer>> trust =
			hint -> hint.getIssuer().equals(PROVIDER) ? Optional.of(OAuthIdentityAssertionIssuer.fromIssuerAndConnectionId(PROVIDER, "connection")) : Optional.empty();
	@NonNull Function<@NonNull OAuthIdentityAssertionContext, @Nullable OAuthAuthorizationDecision> decision = OAuthIdentityAssertionFixture::all;
	@Nullable OAuthAuthorizationServer server;
	private int assertions;
	@FunctionalInterface interface Answer { @NonNull RawResponse get() throws HttpExchangeException; }

	OAuthIdentityAssertionFixture() {
		this.clients.put("client", client("client").build());
		serve(DISCOVERY, discovery(PROVIDER, PROVIDER_KEYS)); serve(PROVIDER_KEYS, ClientAssertionFixture.keySet(KEY, "provider-key"));
		assertEquals(OAuthStoreCommitStatus.COMMITTED, server().initializeFreshIssuer().getStatus()); server().establishNewSubject("user");
	}
	static OAuthServerClientRegistration.@NonNull Builder client(@NonNull String id) {
		return OAuthServerClientRegistration.withClientId(id).configurationVersion("v1").redirectUris(List.of(URI.create(OAuthKeyClientFixture.REDIRECT)))
				.allowedScopesByResource(RESOURCES).identityAssertionPermitted(true).authentication(OAuthIssuerEngineFixture.secret("right"));
	}
	static @NonNull String discovery(@NonNull String issuer, @NonNull String keys) { return "{\"issuer\":\"" + issuer + "\",\"jwks_uri\":\"" + keys + "\"}"; }
	void serve(@NonNull String address, @NonNull String body) { this.web.put(address, () -> response(200, body, Map.of())); }
	static @NonNull RawResponse response(int status, @NonNull String body, @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers) {
		return new RawResponse(status, HttpHeaders.of(headers, (name, value) -> true), body.getBytes(StandardCharsets.UTF_8), null, false, Duration.ZERO);
	}
	private @NonNull RawResponse get(@NonNull URI uri) throws HttpExchangeException {
		this.fetched.add(uri.toString()); Answer answer = this.web.get(uri.toString());
		if (answer == null) throw new HttpExchangeException(HttpExchangeException.Kind.IO);
		return answer.get();
	}
	static OAuthAuthorizationDecision.@NonNull Builder allows(@NonNull OAuthIdentityAssertionContext context) {
		return OAuthAuthorizationDecision.withSubject("user").authorizedScopesByResource(Map.of(context.getResource(), context.getScopes()));
	}
	static @NonNull OAuthAuthorizationDecision all(@NonNull OAuthIdentityAssertionContext context) { return allows(context).build(); }
	final @NonNull OAuthIdentityAssertionAuthorizer authorizer = new OAuthIdentityAssertionAuthorizer() {
		@Override @SuppressWarnings("NullAway") // A null answer is a mistake that the issuer must survive.
		public @NonNull Optional<@NonNull OAuthIdentityAssertionIssuer> findIssuer(@NonNull OAuthIdentityAssertionIssuerHint hint, @NonNull Duration remainingTime) {
			assertTrue(remainingTime.compareTo(Duration.ZERO) > 0); OAuthIdentityAssertionFixture.this.hints.add(hint); return OAuthIdentityAssertionFixture.this.trust.apply(hint);
		}
		@Override @SuppressWarnings("NullAway")
		public @NonNull OAuthAuthorizationDecision authorizeIdentityAssertion(@NonNull OAuthIdentityAssertionContext context, @NonNull Duration remainingTime) {
			assertTrue(remainingTime.compareTo(Duration.ZERO) > 0); OAuthIdentityAssertionFixture.this.contexts.add(context); return OAuthIdentityAssertionFixture.this.decision.apply(context);
		}
	};
	OAuthIdentityAssertionPolicy.@NonNull Builder policy() {
		return OAuthIdentityAssertionPolicy.withAuthorizer(this.authorizer).addressResolver((host, budget) -> { throw new AssertionError("The transport is replaced."); });
	}
	@NonNull OAuthAuthorizationServer server() { if (this.server == null) this.server = builder().build(); return this.server; }
	/** Each build is another server process on the same store and the same web. */
	OAuthAuthorizationServer.@NonNull Builder builder() { return builderWithRealTransport().identityIssuerTransport((uri, profile, deadline) -> get(uri)); }
	/** Such a server asks the resolver of its identity assertion policy and then the network. */
	OAuthAuthorizationServer.@NonNull Builder builderWithRealTransport() {
		var key = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
		return OAuthAuthorizationServer.withIssuer(ISSUER).authorizationEndpoint(URI.create(ISSUER + "/authorize")).tokenEndpoint(URI.create(ISSUER + "/token"))
				.jwksEndpoint(URI.create(ISSUER + "/jwks")).revocationEndpoint(URI.create(ISSUER + "/revoke")).introspectionEndpoint(URI.create(ISSUER + "/introspect"))
				.clientRepository((id, budget) -> Optional.ofNullable(this.clients.get(id))).store(this.store).stateSealer(OAuthIssuerEngineFixture.sealer())
				.resources(RESOURCES).refreshTokensEnabled(true).acknowledgeUnpatchedRuntime(true)
				.signingKeys(OAuthIssuerKeyProvider.fromSnapshot(OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("key",
						key.getPrivateKey(), key.getPublicKey())).generation("g1").publishedAt(NOW.minusSeconds(3600)).build()))
				.grantPolicy((context, budget) -> { throw new AssertionError("This policy is not asked about identity assertions."); })
				.clientAssertionAlgorithms(Set.of(JwsAlgorithm.ES256)).identityAssertionPolicy(policy().build())
				.clientMetadataPolicy(OAuthClientMetadataPolicy.withAddressResolver((host, budget) -> { throw new AssertionError("The transport is replaced."); })
						.cache(InMemoryOAuthClientMetadataCache.fromMaximumEntries(8)).build())
				.clientMetadataTransport((uri, deadline) -> get(uri))
				.clock(new Clock() {
					@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
					@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
					@Override public @NonNull Instant instant() { return OAuthIdentityAssertionFixture.this.store.authorityNow; }
				})
				.observer(new OAuthServerObserver() {
					@Override public void didRejectAssertion(@NonNull AssertionKind kind, @NonNull AssertionRejectionReason reason) {
						OAuthIdentityAssertionFixture.this.events.add(kind + " " + reason);
					}
					@Override public void didRejectEndpoint(@NonNull Endpoint endpoint, OAuthServerException.@NonNull Reason reason, @Nullable Integer statusCode, @NonNull Duration elapsed) {
						OAuthIdentityAssertionFixture.this.events.add(endpoint + " " + reason);
					}
					@Override public void didFailToHandleEndpoint(@NonNull Endpoint endpoint, @NonNull OAuthServerException failure, @NonNull Duration elapsed) {
						OAuthIdentityAssertionFixture.this.events.add(endpoint + " failed " + failure.getReason());
					}
				});
	}
	/** Uses up real time, because the deadline of a request does not follow the store's clock. */
	static void pause(long milliseconds) {
		try { Thread.sleep(milliseconds); } catch (InterruptedException e) { throw new AssertionError(e); }
	}
	void advance(@NonNull Duration time) { this.store.authorityNow = this.store.authorityNow.plus(time); }

	/** A good assertion for the registered client, which a test can spoil. */
	@NonNull ClientAssertionFixture assertion() { return assertion("client"); }
	@NonNull ClientAssertionFixture assertion(@NonNull String clientId) {
		return ClientAssertionFixture.from(PROVIDER, ISSUER, this.store.authorityNow).type(TYPE).key(KEY, TestJws.Algorithm.RS256).keyId("provider-key")
				.claim("sub", "employee-7").claim("client_id", clientId).claim("resource", MCP).claim("scope", "read").jti("id-" + this.assertions++);
	}
	/** The request of the registered client with its secret in the body. A null value leaves a field out. */
	static @NonNull Map<@NonNull String, @NonNull String> fields(@NonNull String assertion, @Nullable String @NonNull ... changes) {
		Map<String, String> fields = new LinkedHashMap<>(Map.of("grant_type", GRANT, "assertion", assertion, "client_id", "client", "client_secret", "right"));
		for (int i = 0; i < changes.length; i += 2) {
			String name = java.util.Objects.requireNonNull(changes[i]), value = changes[i + 1];
			if (value == null) fields.remove(name); else fields.put(name, value);
		}
		return fields;
	}
	private static final @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> HEADERS = Map.of("Content-Type", List.of("application/x-www-form-urlencoded"));
	@NonNull OAuthTokenResult token(@NonNull Map<@NonNull String, @NonNull String> fields) { return token(server(), fields); }
	static @NonNull OAuthTokenResult token(@NonNull OAuthAuthorizationServer on, @NonNull Map<@NonNull String, @NonNull String> fields) {
		return on.tokenResult("POST", null, form(fields).getBytes(StandardCharsets.UTF_8), HEADERS);
	}
	@NonNull JsonObject issued(@NonNull Map<@NonNull String, @NonNull String> fields) { return OAuthKeyClientFixture.issued(token(fields)); }
	@NonNull JsonObject issued(@NonNull ClientAssertionFixture assertion) { return issued(fields(assertion.signed())); }
	/** Checks the answer, the operator's events and that nothing was stored. */
	void refused(@NonNull Map<@NonNull String, @NonNull String> fields, OAuthServerException.@NonNull Reason reason, @NonNull String error, @Nullable String description, @NonNull String @NonNull ... events) {
		var before = Map.copyOf(this.store.rows); this.events.clear();
		OAuthTokenResult.Rejected rejected = assertInstanceOf(OAuthTokenResult.Rejected.class, token(fields)); assertEquals(reason, rejected.getReason());
		assertEquals("{\"error\":\"" + error + "\"" + (description == null ? "" : ",\"error_description\":\"" + description + "\"") + "}",
				new String(rejected.getResponse().toHttpBodyWithCredentials(), StandardCharsets.UTF_8));
		assertEquals(400, rejected.getResponse().getStatusCode()); assertEquals(before, Map.copyOf(this.store.rows));
		List<String> expected = new ArrayList<>(List.of(events)); expected.add("TOKEN " + reason); assertEquals(expected, this.events);
	}
	/** A refused assertion: the client learns {@code description}, the operator learns {@code why}. */
	void refused(@NonNull ClientAssertionFixture assertion, OAuthServerObserver.@NonNull AssertionRejectionReason why, @NonNull String description) {
		refused(fields(assertion.signed()), OAuthServerException.Reason.INVALID_GRANT, "invalid_grant", description, "IDENTITY_ASSERTION " + why);
	}
	void fails(@NonNull Map<@NonNull String, @NonNull String> fields, OAuthServerException.@NonNull Reason reason) {
		var before = Map.copyOf(this.store.rows); this.events.clear();
		assertEquals(reason, assertThrows(OAuthServerException.class, () -> token(fields)).getReason());
		assertEquals(List.of("TOKEN failed " + reason), this.events); assertEquals(before, Map.copyOf(this.store.rows));
	}
	static @NonNull BearerToken bearer(@NonNull JsonObject tokens) {
		return assertInstanceOf(BearerTokenResult.Present.class, BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + text(tokens, "access_token")))).getToken();
	}
	boolean active(@NonNull JsonObject tokens, @NonNull String resource) {
		return server().validateAccessTokenResult(bearer(tokens), resource) instanceof OAuthIssuerAccessTokenResult.Succeeded;
	}
	@NonNull List<@NonNull OAuthStoreEntry> entries(OAuthStoreKey.@NonNull Kind kind) {
		return this.store.rows.values().stream().filter(entry -> entry.getKey().getKind() == kind).toList();
	}
	/** Publishes the document of a client, which may be kept for two minutes, and its keys. */
	void publish(@NonNull String grantTypes, @NonNull String authentication) {
		String document = "{\"client_id\":\"" + OAuthKeyClientFixture.DOCUMENT + "\",\"client_name\":\"Client\",\"redirect_uris\":[\"" + OAuthKeyClientFixture.REDIRECT
				+ "\"],\"grant_types\":[" + grantTypes + "]," + authentication + "}";
		this.web.put(OAuthKeyClientFixture.DOCUMENT, () -> response(200, document, Map.of("Cache-Control", List.of("max-age=120"))));
		serve(OAuthKeyClientFixture.KEYS, ClientAssertionFixture.keySet());
	}
	void publish() { publish("\"authorization_code\",\"" + GRANT + "\"", "\"token_endpoint_auth_method\":\"private_key_jwt\",\"jwks_uri\":\"" + OAuthKeyClientFixture.KEYS + "\""); }
	/** The request of the client that its document describes, with a new assertion of its own. */
	@NonNull Map<@NonNull String, @NonNull String> documentFields(@NonNull String assertion) {
		return fields(assertion, "client_id", OAuthKeyClientFixture.DOCUMENT, "client_secret", null, "client_assertion_type", ClientAssertionFixture.TYPE,
				"client_assertion", ClientAssertionFixture.from(OAuthKeyClientFixture.DOCUMENT, ISSUER, this.store.authorityNow).jti("client-" + this.assertions++).signed());
	}
}
