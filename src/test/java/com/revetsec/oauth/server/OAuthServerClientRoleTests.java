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
import com.revetsec.json.JsonObject;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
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
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.LIMITS;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.REDIRECT;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.RESOURCE;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.deadline;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.resources;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.secret;
import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.text;
import static com.revetsec.oauth.server.OAuthServerClientIdentity.Method.CLIENT_SECRET;
import static com.revetsec.oauth.server.OAuthServerClientIdentity.Method.NONE;
import static com.revetsec.oauth.server.OAuthServerClientIdentity.Method.PRIVATE_KEY_JWT;
import static org.junit.jupiter.api.Assertions.*;

/** What one registration may be: a client for users, a machine, or a resource server that asks about tokens. */
final class OAuthServerClientRoleTests {
	private static final @NonNull String SECOND = "https://resource.example/second";
	OAuthServerClientRoleTests() { }
	/** A registration with a secret and no permission at all. */
	private static OAuthServerClientRegistration.@NonNull Builder builder() {
		return OAuthServerClientRegistration.withClientId("client").configurationVersion("v1").authentication(secret("secret")).authorizationCodePermitted(false);
	}

	@Test void eachRoleIsOneKindOfRegistration() {
		OAuthServerClientRegistration browser = builder().authorizationCodePermitted(true).redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(resources()).build();
		assertTrue(browser.isAuthorizationCodePermitted() && browser.isTokenClient()); assertFalse(browser.isIdentityAssertionPermitted() || browser.isClientCredentialsPermitted());
		OAuthServerClientRegistration both = builder().authorizationCodePermitted(true).identityAssertionPermitted(true).redirectUris(List.of(URI.create(REDIRECT)))
				.allowedScopesByResource(resources()).refreshTokenPermitted(true).build();
		assertTrue(both.isAuthorizationCodePermitted() && both.isIdentityAssertionPermitted() && both.isRefreshTokenPermitted());
		OAuthServerClientRegistration exchange = builder().identityAssertionPermitted(true).allowedScopesByResource(Map.of(RESOURCE, Set.of("read"), SECOND, Set.of("read"))).build();
		assertTrue(exchange.isIdentityAssertionPermitted() && exchange.isTokenClient()); assertEquals(List.of(), exchange.getRedirectUris()); assertEquals(2, exchange.getAllowedScopesByResource().size());
		OAuthServerClientRegistration machine = builder().clientCredentialsPermitted(true).allowedScopesByResource(Map.of(RESOURCE, Set.of("read"))).build();
		assertTrue(machine.isClientCredentialsPermitted() && machine.isTokenClient()); assertFalse(machine.isAuthorizationCodePermitted() || machine.isRefreshTokenPermitted());
		OAuthServerClientRegistration checker = builder().introspectionResources(Set.of(RESOURCE, SECOND)).build();
		assertFalse(checker.isTokenClient()); assertEquals(Set.of(RESOURCE, SECOND), checker.getIntrospectionResources()); assertEquals(Map.of(), checker.getAllowedScopesByResource());
	}
	@TestFactory @NonNull Stream<@NonNull DynamicTest> mixedAndIncompleteRolesAreRefusedAtBuild() {
		Map<String, Set<String>> one = Map.of(RESOURCE, Set.of("read"));
		Map<String, OAuthServerClientRegistration.Builder> builders = new LinkedHashMap<>();
		builders.put("browser and introspection", builder().authorizationCodePermitted(true).redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(one).introspectionResources(Set.of(RESOURCE)));
		builders.put("identity assertion and introspection", builder().identityAssertionPermitted(true).allowedScopesByResource(one).introspectionResources(Set.of(RESOURCE)));
		builders.put("machine and introspection", builder().clientCredentialsPermitted(true).allowedScopesByResource(one).introspectionResources(Set.of(RESOURCE)));
		builders.put("machine and browser", builder().authorizationCodePermitted(true).clientCredentialsPermitted(true).redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(one));
		builders.put("machine and identity assertion", builder().identityAssertionPermitted(true).clientCredentialsPermitted(true).allowedScopesByResource(one));
		builders.put("machine and refresh", builder().clientCredentialsPermitted(true).allowedScopesByResource(one).refreshTokenPermitted(true));
		builders.put("introspection and refresh", builder().introspectionResources(Set.of(RESOURCE)).refreshTokenPermitted(true));
		builders.put("public machine", builder().authentication(null).clientCredentialsPermitted(true).allowedScopesByResource(one));
		builders.put("public identity assertion", builder().authentication(null).identityAssertionPermitted(true).allowedScopesByResource(one));
		builders.put("public introspection", builder().authentication(null).introspectionResources(Set.of(RESOURCE)));
		builders.put("machine with two resources", builder().clientCredentialsPermitted(true).allowedScopesByResource(Map.of(RESOURCE, Set.of("read"), SECOND, Set.of("read"))));
		builders.put("machine without a scope", builder().clientCredentialsPermitted(true).allowedScopesByResource(Map.of(RESOURCE, Set.of())));
		Stream<DynamicTest> mixed = builders.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> assertThrows(IllegalArgumentException.class, entry.getValue()::build)));
		Map<String, OAuthServerClientRegistration.Builder> incomplete = new LinkedHashMap<>();
		incomplete.put("machine without a resource", builder().clientCredentialsPermitted(true));
		incomplete.put("identity assertion without a resource", builder().identityAssertionPermitted(true));
		return Stream.concat(mixed, incomplete.entrySet().stream().map(entry -> DynamicTest.dynamicTest(entry.getKey(), () -> assertThrows(IllegalStateException.class, entry.getValue()::build))));
	}
	/** An application withdraws a permission from a client that is in use. That must not make its registration fail to build. */
	@Test void withdrawnPermissionsLeaveAValidRegistration() {
		OAuthServerClientRegistration.Builder builder = builder().authorizationCodePermitted(true).redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(resources()).refreshTokenPermitted(true);
		assertTrue(builder.build().isAuthorizationCodePermitted()); assertFalse(builder.authorizationCodePermitted(false).build().isAuthorizationCodePermitted());
		assertFalse(builder.refreshTokenPermitted(false).build().isTokenClient());
	}
	@Test void nullResetsANewPermission() {
		OAuthServerClientRegistration checker = builder().identityAssertionPermitted(true).identityAssertionPermitted(null).clientCredentialsPermitted(true).clientCredentialsPermitted(null)
				.introspectionResources(Set.of(RESOURCE)).build();
		assertFalse(checker.isIdentityAssertionPermitted() || checker.isClientCredentialsPermitted());
	}
	/** Without the code permission a registration keeps nothing that only a browser sign-in would use. */
	@Test void unusedBrowserSettingsAreLeftOutInEitherOrder() {
		var first = builder().authorizationCodePermitted(true).redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(resources()).authorizationCodePermitted(false).introspectionResources(Set.of(RESOURCE)).build();
		assertEquals(List.of(), first.getRedirectUris()); assertEquals(Map.of(), first.getAllowedScopesByResource());
		var second = builder().identityAssertionPermitted(true).authorizationCodePermitted(true).redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(resources()).authorizationCodePermitted(false).build();
		assertEquals(List.of(), second.getRedirectUris()); assertEquals(resources(), second.getAllowedScopesByResource());
	}

	/** The builder keeps them, so switching the permission off and on again loses nothing. */
	@Test void browserSettingsReturnWithTheCodePermission() {
		OAuthServerClientRegistration.Builder builder = builder().authorizationCodePermitted(true).redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(resources());
		for (Boolean on : Arrays.asList(true, null)) {
			OAuthServerClientRegistration off = builder.authorizationCodePermitted(false).build(), again = builder.authorizationCodePermitted(on).build();
			assertEquals(List.of(), off.getRedirectUris()); assertEquals(Map.of(), off.getAllowedScopesByResource());
			assertEquals(List.of(URI.create(REDIRECT)), again.getRedirectUris()); assertEquals(resources(), again.getAllowedScopesByResource());
		}
		assertThrows(IllegalStateException.class, () -> builder.authorizationCodePermitted(false).redirectUris(null).authorizationCodePermitted(true).build());
	}

	/** build() already refuses such a registration. The endpoint does not rely on that alone. */
	@Test void introspectionServesOnlyResourceServers() throws Exception {
		OAuthIssuerEngineFixture issuer = new OAuthIssuerEngineFixture(); String token = text(issuer.redeem(issuer.code(), null), "access_token");
		assertTrue(active(issuer, token, builder().introspectionResources(Set.of(RESOURCE)).build()));
		for (OAuthServerClientRegistration client : List.of(
				builder().authorizationCodePermitted(true).redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(resources()).build(),
				builder().identityAssertionPermitted(true).allowedScopesByResource(resources()).build(),
				builder().clientCredentialsPermitted(true).allowedScopesByResource(resources()).build())) {
			unauthorized(issuer, token, client);
			var resources = OAuthServerClientRegistration.class.getDeclaredField("introspectionResources"); resources.setAccessible(true); resources.set(client, Set.of(RESOURCE));
			assertEquals(Set.of(RESOURCE), client.getIntrospectionResources()); unauthorized(issuer, token, client);
		}
	}
	private static void unauthorized(@NonNull OAuthIssuerEngineFixture issuer, @NonNull String token, @NonNull OAuthServerClientRegistration client) {
		int reads = issuer.store.reads;
		assertEquals(OAuthServerAdmissionFailure.Reason.UNAUTHORIZED_CLIENT, assertThrows(OAuthServerAdmissionFailure.class, () -> active(issuer, token, client)).reason());
		assertEquals(reads, issuer.store.reads);
	}
	private static boolean active(@NonNull OAuthIssuerEngineFixture issuer, @NonNull String token, @NonNull OAuthServerClientRegistration client) {
		OAuthServerRequest request = OAuthServerRequest.parse(OAuthServerRequest.Endpoint.INTROSPECTION, "POST", null, ("token=" + token).getBytes(StandardCharsets.UTF_8),
				Map.of("Content-Type", List.of("application/x-www-form-urlencoded"), "Authorization", List.of("Basic Y2xpZW50OnNlY3JldA==")), LIMITS);
		JsonObject body = OAuthStoreRecordCodecV2.parse(new String(new OAuthResourceIntrospection(new OAuthIssuerTokenStatus(issuer.coordinator, issuer.codec, LIMITS, issuer.clock,
				java.time.Duration.ofSeconds(30), 3, 255, 16384), LIMITS, 32768, 16384).introspect(request, (id, budget) -> Optional.of(client), RESOURCE, OAuthIssuerEngineFixture.keys(), deadline()).body(),
				StandardCharsets.UTF_8), 65536);
		return body.find("active").map(value -> ((JsonBoolean) value).getValue()).orElseThrow();
	}

	@Test void identityRanksMethodsAndCoversWhoTheClientIsButNotWhatItMayDo() {
		List<OAuthServerClientIdentity.Method> order = List.of(NONE, CLIENT_SECRET, PRIVATE_KEY_JWT); assertEquals(order, List.of(OAuthServerClientIdentity.Method.values()));
		for (var stored : order) for (var current : order)
			assertEquals(order.indexOf(stored) <= order.indexOf(current), identity("REGISTRY", "client", "v1", current).matches(identity("REGISTRY", "client", "v1", stored).hash()), stored + " then " + current);
		// SHA-256 of {"source":"REGISTRY","clientId":"client","version":"v1","auth":"private_key_jwt"}, calculated outside this library.
		assertEquals("NFaKadnv9vIHMavPEhQUeGTM5H77bbwjgQmYCUQSces", identity("REGISTRY", "client", "v1", PRIVATE_KEY_JWT).hash());
		for (var other : List.of(identity("CIMD", "client", "v1", PRIVATE_KEY_JWT), identity("REGISTRY", "Client", "v1", PRIVATE_KEY_JWT), identity("REGISTRY", "client", "v2", PRIVATE_KEY_JWT)))
			for (var stored : order) assertFalse(other.matches(identity("REGISTRY", "client", "v1", stored).hash()));
		String hash = OAuthServerClientIdentity.registered(builder().authorizationCodePermitted(true).redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(resources()).build()).hash();
		assertEquals(hash, OAuthServerClientIdentity.registered(builder().identityAssertionPermitted(true).allowedScopesByResource(Map.of(SECOND, Set.of("other"))).clientName("Name").build()).hash());
		assertEquals(hash, OAuthServerClientIdentity.registered(builder().introspectionResources(Set.of(RESOURCE)).build()).hash());
	}
	private static @NonNull OAuthServerClientIdentity identity(@NonNull String source, @NonNull String id, @NonNull String version, OAuthServerClientIdentity.@NonNull Method method) {
		return new OAuthServerClientIdentity(source, id, version, method);
	}
	/** A public client that gets a secret keeps its grants. After its next refresh it can no longer do without the secret. */
	@Test void strongerMethodContinuesAGrantAndAWeakerOneNever() {
		OAuthIssuerEngineFixture issuer = new OAuthIssuerEngineFixture(); String first = text(issuer.redeem(issuer.code(), null), "refresh_token");
		issuer.client = OAuthIssuerEngineFixture.client("secret").build();
		String second = text(rotate(issuer, first, "secret"), "refresh_token");
		issuer.client = OAuthIssuerEngineFixture.client(null).build();
		assertEquals(OAuthServerAdmissionFailure.Reason.INVALID_GRANT, assertThrows(OAuthServerAdmissionFailure.class, () -> rotate(issuer, second, null)).reason());
		assertEquals("ACTIVE", issuer.record(OAuthStoreKey.Kind.GRANT).text("status"));
		issuer.client = OAuthIssuerEngineFixture.client("secret").build(); rotate(issuer, second, "secret");
	}
	private static @NonNull JsonObject rotate(@NonNull OAuthIssuerEngineFixture issuer, @NonNull String token, @Nullable String secret) {
		Map<String, String> fields = new LinkedHashMap<>(Map.of("grant_type", "refresh_token", "refresh_token", token, "resource", RESOURCE, "client_id", "client"));
		if (secret != null) fields.put("client_secret", secret);
		return issuer.rotate(OAuthIssuerEngineFixture.post(OAuthServerRequest.Endpoint.TOKEN, OAuthIssuerEngineFixture.form(fields)));
	}
}
