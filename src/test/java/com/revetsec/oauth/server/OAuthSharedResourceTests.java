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

import com.revetsec.ConfigurationDiagnostic;
import java.net.URI;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import static com.revetsec.oauth.server.OAuthIssuerEngineFixture.*;
import static com.revetsec.oauth.server.OAuthMachineClientFixture.bearer;
import static com.revetsec.oauth.server.OAuthServerException.Reason.*;
import static org.junit.jupiter.api.Assertions.*;

/** One audience with independent user and client authorities. */
final class OAuthSharedResourceTests {
	private final @NonNull OAuthMachineClientFixture issuer = new OAuthMachineClientFixture();

	private static OAuthAuthorizationServer.@NonNull Builder shared(OAuthAuthorizationServer.@NonNull Builder builder) {
		return builder.clientCredentialsResources(Map.of(RESOURCE, Set.of("provision"))).sharedResources(Set.of(RESOURCE));
	}

	@Test void declarationIsExactAndCountedOnce() {
		var names = new HashSet<>(Set.of(RESOURCE));
		this.issuer.build(b -> {
			assertSame(b, shared(b).maximumResources(1).sharedResources(names));
			names.clear();
			assertTrue(b.configurationDiagnostics().isEmpty());
			for (String other : List.of("https://RESOURCE.example/mcp", "https://resource.example:443/mcp", RESOURCE + "/")) {
				assertSame(b, b.sharedResources(Set.of(other)));
				assertTrue(b.configurationDiagnostics().contains(ConfigurationDiagnostic.OAUTH_SHARED_RESOURCES_INVALID));
				assertThrows(IllegalArgumentException.class, b::build);
				assertSame(b, b.sharedResources(Set.of(RESOURCE)).clientCredentialsResources(Map.of(other, Set.of("provision"))));
				assertTrue(b.configurationDiagnostics().contains(ConfigurationDiagnostic.OAUTH_SHARED_RESOURCES_INVALID));
				shared(b);
			}
			assertSame(b, b.sharedResources(Set.of()));
			assertEquals(List.of(ConfigurationDiagnostic.OAUTH_CLIENT_CREDENTIALS_RESOURCES_INCOMPATIBLE), b.configurationDiagnostics());
			assertSame(b, shared(b).sharedResources(null));
			assertThrows(IllegalArgumentException.class, b::build);
			assertSame(b, shared(b).clientCredentialsResources(null));
			assertTrue(b.configurationDiagnostics().contains(ConfigurationDiagnostic.OAUTH_SHARED_RESOURCES_INVALID));
			assertSame(b, shared(b).resources(null));
			assertTrue(b.configurationDiagnostics().contains(ConfigurationDiagnostic.OAUTH_SHARED_RESOURCES_INVALID));
			return shared(b.resources(resources()));
		});
	}

	private void registerCollision() {
		this.issuer.register(OAuthServerClientRegistration.withClientId("subject").configurationVersion("v1")
				.redirectUris(List.of(URI.create(REDIRECT))).allowedScopesByResource(resources()).refreshTokenPermitted(true).build());
	}

	private @NonNull OAuthAuthorizationResult approve() {
		var interaction = assertInstanceOf(OAuthAuthorizationResult.InteractionRequired.class,
				this.issuer.server.beginAuthorizationResult("GET", form(Map.of("client_id", "subject", "response_type", "code",
				"redirect_uri", REDIRECT, "resource", RESOURCE, "code_challenge_method", "S256", "code_challenge", CHALLENGE)),
				new byte[0], Map.of(), BROWSER)).getInteraction();
		return this.issuer.server.completeAuthorizationResult(interaction.getInteractionValue(), BROWSER,
				OAuthAuthorizationDecision.withSubject("subject").authorizedScopesByResource(resources()).refreshTokenPermitted(true).build());
	}

	@Test void newApprovalIsAnApplicationError() {
		registerCollision();
		this.issuer.server = this.issuer.build(OAuthSharedResourceTests::shared);
		assertEquals(CONFIGURATION_INVALID, assertThrows(OAuthServerConfigurationException.class, this::approve).getReason());
		assertTrue(this.issuer.entries(OAuthStoreKey.Kind.GRANT).isEmpty());
		assertTrue(this.issuer.entries(OAuthStoreKey.Kind.CODE).isEmpty());
	}

	@Test void identityMappingIsCheckedOnBothDecisions() {
		for (int when : List.of(1, 2)) {
			var f = new OAuthIdentityAssertionFixture();
			String api = OAuthIdentityAssertionFixture.MCP;
			f.server = f.builder().clientCredentialsResources(Map.of(api, Set.of("provision"))).sharedResources(Set.of(api)).build();
			f.server().establishNewSubject("client");
			f.decision = c -> OAuthAuthorizationDecision.withSubject(f.contexts.size() == when ? c.getClientId() : "user")
					.authorizedScopesByResource(Map.of(api, c.getScopes())).build();
			f.fails(OAuthIdentityAssertionFixture.fields(f.assertion().signed()), CONFIGURATION_INVALID);
			assertEquals(when, f.contexts.size());
		}
	}

	private @NonNull String collidingCodeRequest() {
		registerCollision();
		var location = assertInstanceOf(OAuthAuthorizationResult.Completed.class, approve()).getResponse().getLocationWithCredentials().orElseThrow();
		String code = Arrays.stream(location.getRawQuery().split("&")).filter(p -> p.startsWith("code=")).findFirst().orElseThrow();
		return form(Map.of("grant_type", "authorization_code", "client_id", "subject", "resource", RESOURCE,
				"redirect_uri", REDIRECT, "code_verifier", VERIFIER)) + "&" + code;
	}

	@Test void reusingAnOldCodeUnderSharingAlsoEndsTheConflictingGrant() {
		String request = collidingCodeRequest();
		var issued = OAuthMachineClientFixture.json(assertInstanceOf(OAuthTokenResult.Succeeded.class,
				this.issuer.request(request, null)).getResponse());
		assertTrue(this.issuer.active(text(issued, "access_token"), RESOURCE));
		refusedAcrossRollback(request);
		assertFalse(this.issuer.active(text(issued, "access_token"), RESOURCE));
	}

	@Test void oldCodeIsTerminatedEvenAcrossRollback() {
		refusedAcrossRollback(collidingCodeRequest());
		assertTrue(this.issuer.entries(OAuthStoreKey.Kind.ACCESS_TOKEN).isEmpty());
	}

	@Test void oldRefreshIsTerminatedEvenAcrossRollback() {
		registerCollision();
		var tokens = this.issuer.signIn("subject");
		refusedAcrossRollback(form(Map.of("grant_type", "refresh_token", "client_id", "subject", "resource", RESOURCE,
				"refresh_token", text(tokens, "refresh_token"))));
		assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class,
				this.issuer.server.validateAccessTokenResult(bearer(text(tokens, "access_token")), RESOURCE));
	}

	private void refusedAcrossRollback(@NonNull String request) {
		var old = this.issuer.server;
		this.issuer.server = this.issuer.build(OAuthSharedResourceTests::shared);
		assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, this.issuer.request(request, null)).getReason());
		this.issuer.server = old;
		assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, this.issuer.request(request, null)).getReason());
	}

	private void enableSharing() {
		this.issuer.server = this.issuer.build(OAuthSharedResourceTests::shared);
		this.issuer.register(this.issuer.machine().allowedScopesByResource(Map.of(RESOURCE, Set.of("provision"))).build());
	}

	private @NonNull OAuthIssuerCallerResult caller(@NonNull String token) {
		return this.issuer.server.validateCallerResult(bearer(token), RESOURCE);
	}

	@Test void bothKindsUseExactlyOneAuthoritativePath() {
		enableSharing();
		String user = text(this.issuer.signIn(), "access_token"), machine = this.issuer.token();
		this.issuer.events.clear();
		var kinds = new HashSet<OAuthStoreKey.Kind>();
		this.issuer.store.beforeReadKey = key -> kinds.add(key.getKind());
		this.issuer.store.conflicts = 1;
		var checked = assertInstanceOf(OAuthIssuerCallerResult.User.class, caller(user));
		assertEquals("subject", checked.getAccessToken().getSubject().orElseThrow());
		assertFalse(checked.getGrantValue().isEmpty());
		assertTrue(kinds.contains(OAuthStoreKey.Kind.GRANT));
		assertFalse(kinds.contains(OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN));
		kinds.clear();
		var client = assertInstanceOf(OAuthIssuerCallerResult.Client.class, caller(machine));
		assertEquals(OAuthMachineClientFixture.MACHINE, client.getClientId());
		assertEquals(RESOURCE, client.getResource());
		assertEquals(Set.of("provision"), client.getScopes());
		assertEquals(NOW, client.getIssuedAt());
		assertTrue(client.getExpiresAt().isAfter(NOW));
		assertThrows(UnsupportedOperationException.class, () -> client.getScopes().clear());
		assertTrue(kinds.contains(OAuthStoreKey.Kind.CLIENT_ACCESS_TOKEN));
		assertFalse(kinds.contains(OAuthStoreKey.Kind.ACCESS_TOKEN));
		assertFalse(kinds.contains(OAuthStoreKey.Kind.GRANT));
		assertEquals(List.of("CALLER_VALIDATION null", "CALLER_VALIDATION null"), this.issuer.events);
		assertEquals("OAuthIssuerCallerResult{<redacted>}", checked.toString());
		assertEquals(checked.toString(), client.toString());
		var server = this.issuer.server;
		assertInstanceOf(OAuthIssuerAccessTokenResult.Succeeded.class, server.validateAccessTokenResult(bearer(user), RESOURCE));
		assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class, server.validateAccessTokenResult(bearer(machine), RESOURCE));
		assertInstanceOf(OAuthIssuerClientAccessTokenResult.Succeeded.class, server.validateClientAccessTokenResult(bearer(machine), RESOURCE));
		assertInstanceOf(OAuthIssuerClientAccessTokenResult.Rejected.class, server.validateClientAccessTokenResult(bearer(user), RESOURCE));
		assertTrue(this.issuer.active(user, RESOURCE));
		assertTrue(this.issuer.active(machine, RESOURCE));
		for (String value : List.of(user, machine)) {
			var result = assertInstanceOf(OAuthIntrospectionResult.Succeeded.class, this.issuer.introspect(value, null));
			assertTrue(OAuthMachineClientFixture.json(result.getResponse()).toJson().contains("\"active\":true"));
		}
		server.revokeSubject("subject");
		assertInstanceOf(OAuthIssuerCallerResult.BearerRejected.class, caller(user));
		assertInstanceOf(OAuthIssuerCallerResult.Client.class, caller(machine));
		assertFalse(this.issuer.active(user, RESOURCE));
		assertTrue(this.issuer.active(machine, RESOURCE));
		server.revokeAllGrants();
		assertInstanceOf(OAuthIssuerCallerResult.BearerRejected.class, caller(machine));
		assertFalse(this.issuer.active(machine, RESOURCE));
	}

	@Test void unsharedResourcesKeepTheirOriginalKinds() {
		String user = text(this.issuer.signIn(), "access_token"), machine = this.issuer.token();
		assertInstanceOf(OAuthIssuerCallerResult.User.class, caller(user));
		assertInstanceOf(OAuthIssuerCallerResult.Client.class, this.issuer.server.validateCallerResult(bearer(machine), OAuthMachineClientFixture.SCIM));
		assertInstanceOf(OAuthIssuerCallerResult.BearerRejected.class, caller(machine));
		assertThrows(IllegalArgumentException.class, () -> this.issuer.server.validateCallerResult(bearer(user), RESOURCE + "/other"));
	}

	@Test void ambiguousLegacyUserCannotPassAsEitherKind() {
		registerCollision();
		String token = text(this.issuer.signIn("subject"), "access_token");
		assertInstanceOf(OAuthIssuerCallerResult.User.class, caller(token));
		enableSharing();
		assertInstanceOf(OAuthIssuerCallerResult.BearerRejected.class, caller(token));
		assertInstanceOf(OAuthIssuerAccessTokenResult.Rejected.class, this.issuer.server.validateAccessTokenResult(bearer(token), RESOURCE));
		assertInstanceOf(OAuthIssuerClientAccessTokenResult.Rejected.class, this.issuer.server.validateClientAccessTokenResult(bearer(token), RESOURCE));
		assertFalse(this.issuer.active(token, RESOURCE));
	}

	@Test void registrationIsRecheckedAfterAConflict() {
		enableSharing();
		String machine = this.issuer.token();
		this.issuer.store.conflicts = 1;
		this.issuer.store.beforeCommit = () -> this.issuer.clients.remove(OAuthMachineClientFixture.MACHINE);
		this.issuer.events.clear();
		assertInstanceOf(OAuthIssuerCallerResult.BearerRejected.class, caller(machine));
		assertEquals(List.of("CALLER_VALIDATION TOKEN_REVOKED null"), this.issuer.events);
		assertFalse(this.issuer.active(machine, RESOURCE));
		assertInstanceOf(OAuthIssuerCallerResult.User.class, caller(text(this.issuer.signIn(), "access_token")));
	}

	@Test void introspectionRechecksAuthorityForBothRoutes() {
		for (boolean machine : List.of(false, true)) {
			var test = new OAuthSharedResourceTests();
			test.enableSharing();
			var f = test.issuer;
			String token = machine ? f.token() : text(f.signIn(), "access_token");
			f.store.conflicts = 1;
			f.store.beforeCommit = () -> f.clients.remove("gateway");
			assertInstanceOf(OAuthIntrospectionResult.Rejected.class, f.introspect(token, null));
		}
	}

	@Test void malformedAndUnavailableRemainDistinct() {
		enableSharing();
		String token = this.issuer.token();
		this.issuer.events.clear();
		var bad = assertInstanceOf(OAuthIssuerCallerResult.BearerRejected.class, caller(token + "A".repeat(32768)));
		assertEquals(MALFORMED_REQUEST, bad.getReason());
		assertEquals(com.revetsec.oauth.BearerError.INVALID_REQUEST, bad.getBearerError());
		assertTrue(bad.getJoseReason().isEmpty());
		assertTrue(bad.getAccessTokenReason().isEmpty());
		var signature = assertInstanceOf(OAuthIssuerCallerResult.BearerRejected.class, caller("bad"));
		assertEquals(com.revetsec.oauth.BearerError.INVALID_TOKEN, signature.getBearerError());
		assertTrue(signature.getJoseReason().isPresent());
		assertEquals(List.of("CALLER_VALIDATION MALFORMED_REQUEST null", "CALLER_VALIDATION TOKEN_REVOKED null"), this.issuer.events);
		assertFalse(this.issuer.active("bad", RESOURCE));
		this.issuer.events.clear();
		this.issuer.store.fault = new IllegalStateException();
		assertEquals(STORE_UNAVAILABLE, assertThrows(OAuthServerException.class, () -> caller(token)).getReason());
		assertEquals(List.of("CALLER_VALIDATION STORE_UNAVAILABLE"), this.issuer.events);
	}

	@Test void wrongClientRevocationAndScopesStayWithinTheirOwnKind() {
		enableSharing();
		String user = text(this.issuer.signIn(), "access_token"), machine = this.issuer.token();
		this.issuer.revoke(user, "", OAuthMachineClientFixture.MACHINE + ":secret");
		this.issuer.revoke(machine, "&client_id=browser", null);
		var person = assertInstanceOf(OAuthIssuerCallerResult.User.class, caller(user));
		var service = assertInstanceOf(OAuthIssuerCallerResult.Client.class, caller(machine));
		assertFalse(person.getAccessToken().getScopes().contains("provision"));
		assertFalse(service.getScopes().contains("read"));
	}

	@Test void unionLimitCountsOnlyDistinctNames() {
		this.issuer.build(b -> {
			var shared = shared(b).clientCredentialsResources(Map.of(RESOURCE, Set.of("provision"),
					"https://other.example/api", Set.of("provision")));
			assertTrue(shared.maximumResources(1).configurationDiagnostics().contains(ConfigurationDiagnostic.OAUTH_CLIENT_CREDENTIALS_RESOURCES_INVALID));
			assertTrue(shared.maximumResources(2).configurationDiagnostics().isEmpty());
			return b;
		});
	}

	@Test void conflictingGrantCannotUseRefreshGraceAcrossARollback() {
		registerCollision();
		var original = this.issuer.signIn("subject");
		String request = form(Map.of("grant_type", "refresh_token", "client_id", "subject", "resource", RESOURCE,
				"refresh_token", text(original, "refresh_token")));
		var tokens = OAuthMachineClientFixture.json(assertInstanceOf(OAuthTokenResult.Succeeded.class,
				this.issuer.request(request, null)).getResponse());
		var old = this.issuer.server;
		enableSharing();
		assertEquals(INVALID_GRANT, assertInstanceOf(OAuthTokenResult.Rejected.class, this.issuer.request(request, null)).getReason());
		this.issuer.server = old;
		assertEquals(OAuthServerException.Reason.REFRESH_REUSE, assertInstanceOf(OAuthTokenResult.Rejected.class,
				this.issuer.request(request, null)).getReason());
		assertFalse(this.issuer.active(text(tokens, "access_token"), RESOURCE));
	}
}
