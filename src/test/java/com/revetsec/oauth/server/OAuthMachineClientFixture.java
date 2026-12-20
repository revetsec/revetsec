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

import com.revetsec.json.JsonBoolean;
import com.revetsec.json.JsonNumber;
import com.revetsec.json.JsonObject;
import com.revetsec.oauth.BearerToken;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.testing.TestJwk;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.UnaryOperator;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.BROWSER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.CHALLENGE;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.ISSUER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.NOW;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.REDIRECT;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.RESOURCE;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.VERIFIER;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.form;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/** One issuer with a resource for users and one for machine clients, as an application sees it. */
final class OAuthMachineClientFixture {
	static final @NonNull String SCIM = "https://scim.example/v2", MACHINE = "customer-1";
	private static final TestJwk.@NonNull Fixture KEY = TestJwk.Fixture.IDP_SIGNING_RSA_2048;
	final @NonNull OAuthAtomicStoreFixture store = new OAuthAtomicStoreFixture(NOW.plusMillis(250));
	/** This host's clock. It always agrees with the store; tests move {@code store.authorityNow}. */
	final @NonNull Clock clock = new Clock() {
		@Override public @NonNull ZoneId getZone() { return ZoneOffset.UTC; }
		@Override public @NonNull Clock withZone(@NonNull ZoneId zone) { return this; }
		@Override public @NonNull Instant instant() { return OAuthMachineClientFixture.this.store.authorityNow; }
	};
	/** What the application's client repository holds. */
	final @NonNull Map<@NonNull String, @NonNull OAuthServerClientRegistration> clients = new LinkedHashMap<>();
	/** The secrets that the application accepts from machine clients. The gateway keeps its own. */
	final @NonNull List<@NonNull String> secrets = new ArrayList<>(List.of("secret"));
	/** Calls of the repository and of the secret verifier, in order. */
	final @NonNull List<@NonNull String> calls = new ArrayList<>();
	/** Terminal observer events. */
	final @NonNull List<@NonNull String> events = new ArrayList<>();
	@Nullable Runnable beforeLookup;
	@NonNull OAuthAuthorizationServer server;

	OAuthMachineClientFixture() { this(UnaryOperator.identity()); }
	OAuthMachineClientFixture(@NonNull UnaryOperator<OAuthAuthorizationServer.@NonNull Builder> settings) {
		register(machine().build());
		register(OAuthServerClientRegistration.withClientId("browser").configurationVersion("v1").redirectUris(List.of(URI.create(REDIRECT)))
				.allowedScopesByResource(OAuthIssuerEngineFixture.resources()).refreshTokenPermitted(true).build());
		register(OAuthServerClientRegistration.withClientId("gateway").configurationVersion("v1").authorizationCodePermitted(false)
				.authentication(secret()).introspectionResources(Set.of(SCIM, RESOURCE)).build());
		this.server = build(settings);
		assertEquals(OAuthStoreCommitStatus.COMMITTED, this.server.initializeFreshIssuer().getStatus()); this.server.establishNewSubject("subject");
		this.store.reads = 0; this.store.commits = 0; this.events.clear();
	}
	/** Another server instance over the same store, as after a deployment with other settings. */
	@NonNull OAuthAuthorizationServer build(@NonNull UnaryOperator<OAuthAuthorizationServer.@NonNull Builder> settings) {
		OAuthAuthorizationServer.Builder builder = OAuthAuthorizationServer.withIssuer(ISSUER).authorizationEndpoint(at("/authorize")).tokenEndpoint(at("/token")).jwksEndpoint(at("/jwks"))
				.revocationEndpoint(at("/revoke")).introspectionEndpoint(at("/introspect")).store(this.store).clock(this.clock).stateSealer(OAuthIssuerEngineFixture.sealer())
				.clientRepository((id, budget) -> {
					this.calls.add("repository " + id); Runnable hook = this.beforeLookup; if (hook != null) hook.run();
					return Optional.ofNullable(this.clients.get(id));
				})
				.signingKeys(OAuthIssuerKeyProvider.fromSnapshot(keys().build())).resources(OAuthIssuerEngineFixture.resources())
				.clientCredentialsResources(Map.of(SCIM, Set.of("scim", "scim.read")))
				.grantPolicy((context, budget) -> decision(context.getSubject(), requireNonNull(context.getAuthorizedScopesByResource().get(RESOURCE)), context.isRefreshTokenPermitted()))
				.refreshTokensEnabled(true).observer(observer());
		return settings.apply(builder).build();
	}
	static @NonNull URI at(@NonNull String path) { return URI.create(ISSUER + path); }
	static OAuthIssuerKeySnapshot.@NonNull Builder keys() {
		return OAuthIssuerKeySnapshot.withActiveKey(OAuthIssuerSigningKey.fromRsaKeyPair("key", KEY.getPrivateKey(), KEY.getPublicKey())).generation("g1").publishedAt(NOW.minusSeconds(120));
	}
	void register(@NonNull OAuthServerClientRegistration client) { this.clients.put(client.getClientId(), client); }
	OAuthServerClientRegistration.@NonNull Builder machine() { return machine(MACHINE); }
	OAuthServerClientRegistration.@NonNull Builder machine(@NonNull String id) {
		return OAuthServerClientRegistration.withClientId(id).configurationVersion("v1").authentication(secret()).authorizationCodePermitted(false)
				.clientCredentialsPermitted(true).allowedScopesByResource(Map.of(SCIM, Set.of("scim", "scim.read")));
	}
	@NonNull OAuthServerClientAuthentication secret() {
		return OAuthServerClientAuthentication.fromClientSecretVerifier((id, presented, budget) -> {
			this.calls.add("verifier " + id);
			return (id.equals("gateway") ? List.of("secret") : this.secrets).stream().anyMatch(secret -> Arrays.equals(secret.getBytes(StandardCharsets.UTF_8), presented));
		});
	}
	private @NonNull OAuthServerObserver observer() {
		return new OAuthServerObserver() {
			@Override public void didHandleEndpoint(@NonNull Endpoint endpoint, @Nullable Integer status, @NonNull Duration elapsed) { OAuthMachineClientFixture.this.events.add(endpoint + " " + status); }
			@Override public void didRejectEndpoint(@NonNull Endpoint endpoint, OAuthServerException.@NonNull Reason reason, @Nullable Integer status, @NonNull Duration elapsed) {
				OAuthMachineClientFixture.this.events.add(endpoint + " " + reason + " " + status);
			}
			@Override public void didFailToHandleEndpoint(@NonNull Endpoint endpoint, @NonNull OAuthServerException failure, @NonNull Duration elapsed) { OAuthMachineClientFixture.this.events.add(endpoint + " " + failure.getReason()); }
		};
	}
	private static @NonNull OAuthAuthorizationDecision decision(@NonNull String subject, @NonNull Set<@NonNull String> scopes, boolean refresh) {
		return OAuthAuthorizationDecision.withSubject(subject).authorizedScopesByResource(Map.of(RESOURCE, scopes)).refreshTokenPermitted(refresh).build();
	}

	static byte @NonNull [] bytes(@NonNull String value) { return value.getBytes(StandardCharsets.UTF_8); }
	static @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers(@Nullable String basic) {
		Map<String, List<String>> headers = new LinkedHashMap<>(); headers.put("Content-Type", List.of("application/x-www-form-urlencoded"));
		if (basic != null) headers.put("Authorization", List.of("Basic " + Base64.getEncoder().encodeToString(bytes(basic))));
		return headers;
	}
	/** Sends this form to the token endpoint, with an ID and secret for the header if {@code basic} is not null. */
	@NonNull OAuthTokenResult request(@NonNull String body, @Nullable String basic) { return this.server.tokenResult("POST", null, bytes(body), headers(basic)); }
	@NonNull JsonObject issued(@NonNull String scope) {
		return json(assertInstanceOf(OAuthTokenResult.Succeeded.class, request("grant_type=client_credentials&scope=" + scope, MACHINE + ":secret")).getResponse());
	}
	/** A fresh access token of the machine client. */
	@NonNull String token() { return text(issued(""), "access_token"); }
	/** The tokens of a user who signs in through the browser client. */
	@NonNull JsonObject signIn() { return signIn("browser"); }
	@NonNull JsonObject signIn(@NonNull String clientId) {
		var interaction = assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class, this.server.beginAuthorizationResult("GET", form(Map.of("client_id", clientId,
				"response_type", "code", "redirect_uri", REDIRECT, "resource", RESOURCE, "code_challenge_method", "S256", "code_challenge", CHALLENGE)), new byte[0], Map.of(), BROWSER)).getInteraction();
		URI location = assertInstanceOf(OAuthAuthorizationResult.Completed.class, this.server.completeAuthorizationResult(interaction.getInteractionValue(), BROWSER,
				decision("subject", Set.of("read"), true))).getResponse().getLocationWithCredentials().orElseThrow();
		String code = Arrays.stream(location.getRawQuery().split("&")).filter(part -> part.startsWith("code=")).findFirst().orElseThrow().substring(5);
		return json(assertInstanceOf(OAuthTokenResult.Succeeded.class, request(form(Map.of("grant_type", "authorization_code", "client_id", clientId, "resource", RESOURCE,
				"redirect_uri", REDIRECT, "code_verifier", VERIFIER)) + "&code=" + code, null)).getResponse());
	}
	@NonNull OAuthIssuerClientAccessTokenResult validate(@NonNull String token) { return this.server.validateClientAccessTokenResult(bearer(token), SCIM); }
	/** Whether an online check accepts this token right now. */
	boolean accepts(@NonNull String token) { return validate(token) instanceof OAuthIssuerClientAccessTokenResult.Succeeded; }
	@NonNull OAuthServerResponse revoke(@NonNull String token, @NonNull String extra, @Nullable String basic) {
		return assertInstanceOf(OAuthRevocationResult.Succeeded.class, this.server.revokeResult("POST", null, bytes(form(Map.of("token", token)) + extra), headers(basic))).getResponse();
	}
	/** @param resource the resource parameter, or null to leave it out */
	@NonNull OAuthIntrospectionResult introspect(@NonNull String token, @Nullable String resource) {
		Map<String, String> fields = new LinkedHashMap<>(Map.of("token", token)); if (resource != null) fields.put("resource", resource);
		return this.server.introspectionResult("POST", null, bytes(form(fields)), headers("gateway:secret"));
	}
	boolean active(@NonNull String token, @NonNull String resource) {
		JsonObject answer = json(assertInstanceOf(OAuthIntrospectionResult.Succeeded.class, introspect(token, resource)).getResponse());
		boolean active = answer.find("active").map(value -> ((JsonBoolean) value).getValue()).orElseThrow();
		if (!active) assertEquals("{\"active\":false}", answer.toJson());
		return active;
	}
	static @NonNull BearerToken bearer(@NonNull String token) {
		return assertInstanceOf(BearerTokenResult.Present.class, BearerToken.fromAuthorizationHeaderValuesResult(List.of("Bearer " + token))).getToken();
	}
	static @NonNull JsonObject json(@NonNull OAuthServerResponse response) { return OAuthStoreRecordCodecV2.parse(new String(response.toHttpBodyWithCredentials(), StandardCharsets.UTF_8), 65536); }
	/** The unverified claims of a token. */
	static @NonNull JsonObject claims(@NonNull String token) { return OAuthStoreRecordCodecV2.parse(new String(Base64.getUrlDecoder().decode(token.split("\\.", -1)[1]), StandardCharsets.UTF_8), 65536); }
	static long number(@NonNull JsonObject json, @NonNull String name) { return json.find(name).map(value -> ((JsonNumber) value).getLongValueExact().orElseThrow()).orElseThrow(); }
	@NonNull List<@NonNull OAuthStoreEntry> entries(OAuthStoreKey.@NonNull Kind kind) { return this.store.rows.values().stream().filter(entry -> entry.getKey().getKind() == kind).toList(); }
}
